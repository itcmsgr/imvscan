// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Samples the server while a job runs and separates the use of others from that of the job
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — sampler, share of others and unit tests
// =============================================================================
//! A scan makes pressure itself: it reads disks and uses CPUs. Pressure alone says nothing about others, so each sample
//! also says what the server does without this process. A value that cannot be separated counts as the use of others.
//!
//! [`run_controlled`] runs a job beside one thread that takes a sample each second and applies what the controller decides.
//! Under `manual` there is no such thread.

use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;

use super::controller::{State, too_loaded};
use super::telemetry::{Pressure, Reading, Sample};
use super::{Control, Controller, Domain, GovernorHandle, JobBudget, Preset, ReasonCode, StopReason};
use crate::platform::CancelToken;

/// Others use the CPUs from this part on, per mille of all CPUs. Starting value, not measured on many servers.
pub const OTHERS_CPU_PERMILLE: u32 = 250;
/// Others use the disks from this many bytes or requests per second on. Starting values. A small database makes few bytes
/// and many requests.
pub const OTHERS_DISK_BYTES: u64 = 1024 * 1024;
pub const OTHERS_DISK_REQUESTS: u64 = 20;
/// The limit for bytes where the own requests are not counted, so that requests say nothing about others. 256 KiB per second are 16
/// requests of a database with pages of 16 KiB. Source: 9 scans of a server that did nothing else, none reached it (a test server
/// with no other load, 2026-12-27).
/// To be confirmed on other servers and beside a small database.
pub const OTHERS_DISK_BYTES_ONLY: u64 = 256 * 1024;

const EVERY: Duration = Duration::from_secs(1);

/// What the server did in one interval besides this process. `None`: it cannot be told.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Others {
    pub cpu_permille: Option<u32>,
    pub disk_bytes_per_s: Option<u64>,
    pub disk_requests_per_s: Option<u64>,
    /// The own requests are not counted here, so those of others are never known. Then only the bytes decide.
    pub only_bytes: bool,
}

impl Others {
    pub fn of(s: &Sample) -> Self {
        let known = |r: Reading<u64>| r.into_known();
        // The disks that hold the scanned files. Without one there is nothing to compare.
        let sum = |f: fn(&super::telemetry::IoValues) -> Reading<u64>| {
            let all = s.disks.iter().map(|d| known(f(&d.io))).try_fold(0u64, |a, n| Some(a.saturating_add(n?)));
            all.filter(|_| !s.disks.is_empty())
        };
        let bytes = sum(|io| io.read_bytes_per_s).zip(sum(|io| io.write_bytes_per_s)).map(|(r, w)| r.saturating_add(w));
        Others {
            cpu_permille: s.cpu.busy_permille.into_known().zip(s.cpu.own_permille.into_known()).map(|(b, o)| b.saturating_sub(o)),
            disk_bytes_per_s: bytes.zip(known(s.io.own_bytes_per_s)).map(|(b, o)| b.saturating_sub(o)),
            disk_requests_per_s: sum(|io| io.requests_per_s).zip(known(s.io.own_requests_per_s)).map(|(n, o)| n.saturating_sub(o)),
            only_bytes: matches!(s.io.own_requests_per_s, Reading::Unsupported),
        }
    }

    /// Whether others use the CPUs. Not known counts as yes.
    pub fn use_cpu(&self) -> bool {
        self.cpu_permille.is_none_or(|n| n >= OTHERS_CPU_PERMILLE)
    }

    /// Whether others use the disks. Not known counts as yes.
    pub fn use_disk(&self) -> bool {
        if self.only_bytes {
            return self.disk_bytes_per_s.is_none_or(|n| n >= OTHERS_DISK_BYTES_ONLY);
        }
        self.disk_bytes_per_s.is_none_or(|n| n >= OTHERS_DISK_BYTES) || self.disk_requests_per_s.is_none_or(|n| n >= OTHERS_DISK_REQUESTS)
    }
}

/// What the samples of a job showed (`resources.server` of the report). Each value is the highest one; null: never known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Observed {
    pub samples: u64,
    /// Values that the last sample lacked.
    pub missing: Vec<&'static str>,
    /// `kernel`: the waiting times below. `fallback`: this kernel gives none; how busy CPUs and disks are decided, and the job
    /// never had more than half of its workers and of the time for reading.
    pub pressure_source: &'static str,
    /// Part of the time in which some program waited, average of 10 seconds, in hundredths of a percent.
    pub cpu_pressure: Option<u64>,
    pub io_pressure: Option<u64>,
    pub memory_pressure: Option<u64>,
    /// Use by others: CPU in per mille of all CPUs, disks with the scanned files in bytes and requests per second.
    pub others_cpu_permille: Option<u32>,
    pub others_disk_bytes_per_s: Option<u64>,
    pub others_disk_requests_per_s: Option<u64>,
    /// The requests of others are never known here: a neighbour below 256 KiB per second is not noticed.
    pub small_neighbours_not_seen: bool,
    /// The use of others cannot be seen on this storage at all.
    pub others_disk_not_seen: bool,
    /// Most workers that ran at the same time, and how often one more was taken back because the job was not faster with it.
    pub most_workers: usize,
    /// Workers that were set, and the CPUs that this process may use: never more workers than that.
    pub workers_set: Option<usize>,
    pub cpus: Option<usize>,
    pub workers_without_gain: u64,
    /// How often the job went below full speed for others, for how long (with pauses), and why.
    pub slowed: u64,
    pub slowed_ms: u64,
    /// Pauses, their time together, and those that ended at once because the pressure was that of the job.
    pub paused: u64,
    pub paused_ms: u64,
    pub needless_pauses: u64,
    /// Lowest part of the time in which the job was allowed to read, in percent; null: there was no bound. No limit of the disk.
    pub lowest_read_share: Option<u64>,
    /// What the job itself got from the disks and wrote to them, bytes per second on average: in all samples, and in those with
    /// such a bound.
    pub own_disk_bytes_per_s: Option<u64>,
    pub own_disk_bytes_per_s_bound: Option<u64>,
    pub slowed_for: Vec<ReasonCode>,
}

impl Observed {
    fn add(&mut self, s: &Sample) {
        fn most<T: Ord>(a: &mut Option<T>, b: Option<T>) {
            // `None` is lower than every value.
            if b > *a {
                *a = b;
            }
        }
        let some = |p: Reading<Pressure>| p.into_known().map(|p| u64::from(p.some.avg10));
        let o = Others::of(s);
        self.samples += 1;
        self.missing = s.missing();
        most(&mut self.cpu_pressure, some(s.cpu.pressure.host));
        most(&mut self.io_pressure, some(s.io.pressure.host));
        most(&mut self.memory_pressure, some(s.memory.pressure.host));
        most(&mut self.others_cpu_permille, o.cpu_permille);
        most(&mut self.others_disk_bytes_per_s, o.disk_bytes_per_s);
        most(&mut self.others_disk_requests_per_s, o.disk_requests_per_s);
        // The first sample has nothing to compare with.
        self.others_disk_not_seen = s.disks.is_empty() || (self.samples > 1 && o.disk_bytes_per_s.is_none());
        self.small_neighbours_not_seen = o.only_bytes && !self.others_disk_not_seen;
    }
}

fn ms(now: Duration, then: Duration) -> u64 {
    now.saturating_sub(then).as_millis() as u64
}

/// Wait at most `wait` until the server is not too loaded for a new job. Returns how long that took, or why the job should not start.
/// Under `manual` nothing is looked at.
pub fn wait_for_calm(governor: &GovernorHandle, wait: Duration, cancel: &CancelToken) -> Result<Duration, &'static str> {
    let clock = &governor.0.clock;
    let from = clock.now();
    let fault = || crate::platform::failure::fault_error("pressure").then_some("injected fault");
    while governor.preset() != Preset::Manual
        && let Some(why) = too_loaded(&governor.sample()).or_else(fault)
    {
        let waited = clock.now().saturating_sub(from);
        if waited >= wait || cancel.requested().is_some() {
            return Err(why);
        }
        clock.sleep(EVERY.min(wait - waited));
    }
    Ok(clock.now().saturating_sub(from))
}

/// Ends the sampler when the work ends, also when it ends in a panic.
struct Finish<'a>(&'a Mutex<bool>, &'a Condvar);

impl Drop for Finish<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.1.notify_all();
    }
}

/// What the sampler set ends with it, also when it ends in a panic: nobody else would end a pause.
struct Undo<'a>(&'a JobBudget);

impl Drop for Undo<'_> {
    fn drop(&mut self) {
        self.0.set_worker_permits(self.0.grants().workers);
        self.0.set_read_share(None, false);
        self.0.set_paused(false);
    }
}

/// A job that nobody watches any more ends. The panic then ends the program as an internal failure, without a result (ADR-036).
struct Alone<'a>(&'a JobBudget);

impl Drop for Alone<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.stop(StopReason::PauseBound);
        }
    }
}

/// Run `work`, which works under `job`, on this thread. Meanwhile take samples and set the workers of the job, unless the
/// preset is `manual`. `disk_full` is asked each time, with every preset: true ends the job. Nothing that this set stays set.
pub fn run_controlled<T>(
    governor: &GovernorHandle,
    job: &JobBudget,
    disk_full: impl Fn() -> bool + Sync,
    work: impl FnOnce() -> T,
) -> (T, Option<Observed>) {
    run_controlled_every(governor, job, EVERY, disk_full, work)
}

/// [`run_controlled`] with another time between two samples (tests).
pub fn run_controlled_every<T>(
    governor: &GovernorHandle,
    job: &JobBudget,
    every: Duration,
    disk_full: impl Fn() -> bool + Sync,
    work: impl FnOnce() -> T,
) -> (T, Option<Observed>) {
    let (done, ended) = (Mutex::new(false), Condvar::new());
    // Waits for the next look. True: the work is done.
    let over = || {
        let d = done.lock().unwrap_or_else(PoisonError::into_inner);
        *ended.wait_timeout_while(d, every, |d| !*d).unwrap_or_else(PoisonError::into_inner).0
    };
    let watch = || {
        if governor.preset() == Preset::Manual {
            // The protection of the disk is no adaptation.
            loop {
                crate::platform::failure::fault_point("sampler");
                crate::platform::failure::fault_point_late("sampler", job.now());
                if disk_full() {
                    job.stop(StopReason::DiskFloor);
                }
                if over() {
                    return None;
                }
            }
        }
        let _undo = Undo(job);
        let mut seen = Observed::default();
        let limit = job.policy().job.max_duration_s.map(Duration::from_secs);
        let mut control = Controller::new(job.grants().workers, limit);
        if let Some(g) = job.growth() {
            control.allow_growth(g);
            (seen.workers_set, seen.cpus) = (Some(g.set), Some(g.cpus));
        }
        let mut slow_since = None;
        // Bytes per second and samples: all, and those with a bound of the reading.
        let mut own = [(0u128, 0u128); 2];
        loop {
            crate::platform::failure::fault_point("sampler");
            crate::platform::failure::fault_point_late("sampler", job.now());
            let (s, now) = (governor.sample(), governor.0.clock.now());
            seen.add(&s);
            let (state, workers, share) = (control.state(), control.workers(), control.read_share());
            if let Reading::Known(n) = s.io.own_bytes_per_s {
                for (sum, samples) in own.iter_mut().take(1 + usize::from(share.0.is_some())) {
                    (*sum, *samples) = (*sum + u128::from(n), *samples + 1);
                }
            }
            // Growth only where nothing else changed, so that each change has one reason.
            if let Some(code) = control.step(&s, now).or_else(|| control.grow(&s, job.work(), now)) {
                let paused = control.state() == State::Paused;
                if workers != control.workers() {
                    job.set_worker_permits(control.workers());
                    seen.workers_without_gain += u64::from(matches!(code, ReasonCode::NoMarginalGain | ReasonCode::IoLatencyIncreased));
                    governor.record(code, Domain::Host, Control::Workers, workers as u64, control.workers() as u64);
                }
                let new = control.read_share();
                if share != new {
                    job.set_read_share(new.0, new.1);
                    governor.record(code, Domain::Host, Control::ReadShare, share.0.unwrap_or(100), new.0.unwrap_or(100));
                    seen.lowest_read_share = seen.lowest_read_share.into_iter().chain(new.0).min();
                }
                if paused != (state == State::Paused) {
                    job.set_pause_reason(paused.then_some(match code {
                        ReasonCode::MemoryPressureHigh => "the server is short of memory",
                        _ => "the disks of the server are overloaded",
                    }));
                    governor.record(code, Domain::Host, Control::Paused, u64::from(!paused), u64::from(paused));
                    seen.paused += u64::from(paused);
                }
                let better = matches!(
                    code,
                    ReasonCode::DeviceRecovered
                        | ReasonCode::TelemetryUnavailable
                        | ReasonCode::IoHeadroomAvailable
                        | ReasonCode::NoMarginalGain
                        | ReasonCode::IoLatencyIncreased
                );
                if !better && !seen.slowed_for.contains(&code) {
                    seen.slowed_for.push(code);
                }
                if control.state() == State::Normal {
                    seen.slowed_ms += slow_since.take().map_or(0, |t| ms(now, t));
                } else if slow_since.is_none() {
                    seen.slowed += 1;
                    slow_since = Some(now);
                }
            }
            seen.most_workers = seen.most_workers.max(control.workers());
            // Test only: a pause of a few seconds, for the lines on the terminal.
            if crate::platform::failure::fault_error("pause") {
                match seen.samples {
                    1 => job.set_pause_reason(Some("the server is short of memory")),
                    5 => job.set_pause_reason(None),
                    _ => {}
                }
            }
            let full = disk_full().then_some(StopReason::DiskFloor);
            if let Some(reason) = control.must_end(now).or(full) {
                job.stop(reason);
            }
            if over() {
                let now = governor.0.clock.now();
                seen.slowed_ms += slow_since.map_or(0, |t| ms(now, t));
                seen.paused_ms = control.paused_for(now).as_millis() as u64;
                seen.needless_pauses = control.needless_pauses();
                [seen.own_disk_bytes_per_s, seen.own_disk_bytes_per_s_bound] = own.map(|(sum, n)| sum.checked_div(n).map(|b| b as u64));
                seen.pressure_source = if control.is_fallback() { "fallback" } else { "kernel" };
                return Some(seen);
            }
        }
    };
    let seen = Mutex::new(None);
    // The handle is not joined: the scope then passes on a panic of this thread, also one after which the work went well.
    let out = std::thread::scope(|scope| {
        scope.spawn(|| {
            let _alone = Alone(job);
            let all = watch();
            *seen.lock().unwrap_or_else(PoisonError::into_inner) = all;
        });
        let _finish = Finish(&done, &ended);
        work()
    });
    (out, seen.into_inner().unwrap_or_else(PoisonError::into_inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::telemetry::tests::full;
    use crate::governor::telemetry::{DeviceClass, DiskSample, FakeTelemetry, IoValues, TelemetrySource};
    use crate::governor::{Ceilings, JobClass, LimitPolicy};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn job(g: &GovernorHandle) -> JobBudget {
        let policy = LimitPolicy::from_config(&crate::config::Config::default());
        g.job_budget(JobClass::Reader, policy, crate::platform::CancelToken::new())
    }

    /// Counts its samples.
    #[derive(Debug)]
    struct Counted(FakeTelemetry, Arc<AtomicUsize>);

    impl TelemetrySource for Counted {
        fn sample(&self) -> Sample {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.sample()
        }
    }

    fn disk(bytes: u64, requests: u64) -> DiskSample {
        let mut io = IoValues::all(&Reading::<()>::Unknown);
        (io.read_bytes_per_s, io.write_bytes_per_s, io.requests_per_s) =
            (Reading::Known(bytes), Reading::Known(0), Reading::Known(requests));
        DiskSample { major: 8, minor: 0, class: DeviceClass::Ssd, io }
    }

    fn sample(busy: u32, own: u32, disks: Vec<DiskSample>, own_bytes: u64, own_requests: u64) -> Sample {
        let mut s = full();
        (s.cpu.busy_permille, s.cpu.own_permille, s.disks) = (Reading::Known(busy), Reading::Known(own), disks);
        (s.io.own_bytes_per_s, s.io.own_requests_per_s) = (Reading::Known(own_bytes), Reading::Known(own_requests));
        s
    }

    /// Waits until `done`, at most 10 seconds.
    fn soon(done: impl Fn() -> bool) -> bool {
        let from = std::time::Instant::now();
        while !done() && from.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(1));
        }
        done()
    }

    fn short_of_memory() -> GovernorHandle {
        let mut s = full();
        s.memory.available_bytes = Reading::Known(1 << 20);
        GovernorHandle::new(Preset::Auto, 2, Ceilings::default(), Box::new(FakeTelemetry::new([s]))).ok().unwrap()
    }

    /// Whether a worker of `job` gets on with its work.
    fn goes_on(job: &JobBudget) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        let j = job.clone();
        std::thread::spawn(move || {
            let ok = j.worker_permit().is_ok();
            j.gate();
            let _ = tx.send(ok);
        });
        rx.recv_timeout(Duration::from_secs(5)) == Ok(true)
    }

    /// The last file is read already, so nothing of the scan notices the pause. What comes after the scan needs permits too.
    #[test]
    fn a_pause_that_begins_with_the_last_file_ends_with_the_sampler() {
        let g = short_of_memory();
        let job = job(&g);
        let (paused, seen) = run_controlled_every(&g, &job, Duration::from_millis(1), || false, || soon(|| job.is_paused()));
        assert_eq!((paused, seen.map(|o| o.paused)), (true, Some(1)));
        assert!(goes_on(&job), "nobody is left to end the pause");
        assert_eq!((job.read_share(), job.worker_permits().0), ((None, false), 2));
    }

    /// The job ends then; a pause that nobody ends would hold it for ever.
    #[test]
    fn a_sampler_that_dies_leaves_no_pause_behind() {
        let g = short_of_memory();
        let job = job(&g);
        let disk_full = || {
            assert!(!job.is_paused(), "the sampler dies in a pause");
            false
        };
        let was = std::sync::atomic::AtomicBool::new(false);
        let work = || {
            // The pause is short, so what counts is that it is over.
            let paused = soon(|| g.decisions().0.iter().any(|d| d.control == Control::Paused));
            was.store(paused && soon(|| job.stop_reason().is_some() && !job.is_paused()), Ordering::SeqCst);
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_controlled_every(&g, &job, Duration::from_millis(1), disk_full, work)
        }));
        assert!(was.load(Ordering::SeqCst) && r.is_err(), "{r:?}");
    }

    /// The protection of the disk is no adaptation.
    #[test]
    fn the_disk_is_watched_with_every_preset() {
        for preset in [Preset::Manual, Preset::Auto] {
            let g = GovernorHandle::new(preset, 2, Ceilings::default(), Box::new(FakeTelemetry::new([full()]))).ok().unwrap();
            let job = job(&g);
            let (ended, seen) = run_controlled_every(&g, &job, Duration::from_millis(1), || true, || soon(|| job.stop_reason().is_some()));
            assert_eq!((ended, job.stop_reason()), (true, Some(StopReason::DiskFloor)), "{preset:?}");
            assert_eq!(seen.is_some(), preset == Preset::Auto, "manual looks at nothing else");
        }
    }

    #[test]
    fn own_use_is_not_the_use_of_others() {
        const MB: u64 = 1 << 20;
        // The scan alone uses the server.
        let o = Others::of(&sample(950, 900, vec![disk(100 * MB, 900)], 100 * MB, 1000));
        assert_eq!((o.cpu_permille, o.use_cpu(), o.use_disk()), (Some(50), false, false));
        // Somebody else too.
        let o = Others::of(&sample(950, 300, vec![disk(100 * MB, 900)], 50 * MB, 1000));
        assert!(o.use_cpu() && o.use_disk());
        // A small database: hardly any bytes, but requests. Two disks count together.
        let o = Others::of(&sample(100, 100, vec![disk(100 * MB, 900), disk(200_000, 50)], 100 * MB, 900));
        assert_eq!((o.disk_requests_per_s, o.use_cpu(), o.use_disk()), (Some(50), false, true));
    }

    /// Without the count of the cgroup the rule for requests is out, and no missing value stands in for it.
    #[test]
    fn where_own_requests_are_not_counted_only_the_bytes_decide() {
        const KB: u64 = 1024;
        let of = |others: u64, requests: u64| {
            let mut s = sample(100, 100, vec![disk(50_000 * KB + others, requests)], 50_000 * KB, 0);
            s.io.own_requests_per_s = Reading::Unsupported;
            Others::of(&s)
        };
        assert_eq!((of(0, 5000).use_disk(), of(0, 5000).disk_requests_per_s), (false, None), "the scan alone");
        assert!(!of(255 * KB, 5000).use_disk() && of(256 * KB, 0).use_disk());
        // With the count both limits stay as they were.
        let counted = |others, requests| Others::of(&sample(100, 100, vec![disk(others, requests)], 0, 0)).use_disk();
        assert_eq!([counted(300 * KB, 19), counted(300 * KB, 20), counted(1024 * KB, 0)], [false, true, true]);
        // Bytes that cannot be compared still count as others.
        let mut s = sample(100, 100, vec![], 0, 0);
        s.io.own_requests_per_s = Reading::Unsupported;
        assert!(Others::of(&s).use_disk());
    }

    #[test]
    fn what_cannot_be_separated_counts_as_others() {
        let mut s = sample(100, 100, vec![disk(0, 0)], 0, 0);
        assert!(!Others::of(&s).use_cpu() && !Others::of(&s).use_disk());
        s.io.own_requests_per_s = Reading::Error;
        assert!(Others::of(&s).use_disk());
        s.cpu.own_permille = Reading::Unknown;
        assert!(Others::of(&s).use_cpu());
        assert!(Others::of(&sample(0, 0, vec![], 0, 0)).use_disk(), "storage without a known disk");
        assert_eq!(Others::of(&Sample::unavailable()), Others::default());
    }

    #[test]
    fn the_report_has_the_highest_values_and_names_what_is_missing() {
        let mut last = sample(300, 100, vec![disk(0, 0)], 0, 0);
        last.cpu.quota_millicpus = Reading::Error;
        let samples = [Sample::unavailable(), sample(900, 100, vec![disk(5000, 7)], 1000, 2), last];
        let taken = Arc::new(AtomicUsize::new(0));
        let Ok(g) =
            GovernorHandle::new(Preset::Auto, 2, Ceilings::default(), Box::new(Counted(FakeTelemetry::new(samples), taken.clone())))
        else {
            unreachable!()
        };
        let (out, seen) = run_controlled_every(
            &g,
            &job(&g),
            Duration::from_millis(1),
            || false,
            || {
                while taken.load(Ordering::SeqCst) < 4 {
                    std::thread::yield_now();
                }
                7
            },
        );
        let Some(seen) = seen else { unreachable!() };
        assert_eq!(out, 7);
        assert!(seen.samples >= 4);
        assert_eq!(seen.missing, ["cpu_quota"]);
        assert_eq!(
            (seen.others_cpu_permille, seen.others_disk_bytes_per_s, seen.others_disk_requests_per_s),
            (Some(800), Some(4000), Some(5))
        );
        assert_eq!(seen.io_pressure, Some(150));
    }

    #[test]
    fn a_job_waits_for_a_calmer_server_as_long_as_it_may() {
        let mut busy = full();
        (busy.memory.total_bytes, busy.memory.available_bytes) = (Reading::Known(64 << 30), Reading::Known(1 << 20));
        let calm = full();
        let governor = |preset, samples: Vec<Sample>| {
            let (telemetry, clock) = (FakeTelemetry::new(samples), crate::governor::FakeClock::new().clock());
            GovernorHandle::with_clock(preset, 1, Ceilings::default(), Box::new(telemetry), clock).ok()
        };
        let try_with = |preset, samples: &[&Sample], wait: u64, cancel: &CancelToken| {
            let g = governor(preset, samples.iter().map(|s| (*s).clone()).collect());
            g.map(|g| wait_for_calm(&g, Duration::from_secs(wait), cancel).map(|d| d.as_secs()).map_err(|_| ()))
        };
        let go = CancelToken::new();
        assert_eq!(try_with(Preset::Auto, &[&calm], 0, &go), Some(Ok(0)));
        assert_eq!(try_with(Preset::Auto, &[&busy], 0, &go), Some(Err(())));
        assert_eq!(try_with(Preset::Auto, &[&busy, &busy, &calm], 10, &go), Some(Ok(2)));
        assert_eq!(try_with(Preset::Auto, &[&busy], 10, &go), Some(Err(())));
        assert_eq!(try_with(Preset::Manual, &[&busy], 0, &go), Some(Ok(0)));
        go.request(15);
        assert_eq!(try_with(Preset::Auto, &[&busy], 1 << 40, &go), Some(Err(())));
    }

    #[test]
    fn manual_takes_no_sample_and_a_panic_ends_the_sampler() {
        let Ok(g) = GovernorHandle::manual(1, Ceilings::default()) else { unreachable!() };
        assert_eq!(run_controlled(&g, &job(&g), || true, || 1), (1, None));
        let Ok(g) = GovernorHandle::new(Preset::Auto, 1, Ceilings::default(), Box::new(FakeTelemetry::new([]))) else { unreachable!() };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_controlled_every(&g, &job(&g), Duration::from_secs(3600), || false, || panic!("work"))
        }));
        assert!(r.is_err());
    }

    #[test]
    fn a_panic_of_the_sampler_ends_the_job_and_gives_no_result() {
        for preset in [Preset::Manual, Preset::Auto] {
            let g = GovernorHandle::new(preset, 1, Ceilings::default(), Box::new(FakeTelemetry::new([full()])));
            let Ok(g) = g else { unreachable!() };
            let job = job(&g);
            let from = std::time::Instant::now();
            let work = || {
                while job.stop_reason().is_none() && from.elapsed() < Duration::from_secs(20) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            };
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_controlled_every(&g, &job, Duration::from_millis(1), || panic!("sampler"), work)
            }));
            assert!(r.is_err() && job.stop_reason().is_some(), "{preset:?}: {r:?}");
        }
    }
}
