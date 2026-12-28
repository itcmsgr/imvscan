// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Decides from the samples of a job when it slows down for others and when it goes on at full speed
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — states, limits and unit tests
// =============================================================================
//! The decisions only: no thread, no file, no clock of its own. [`super::others`] feeds it one sample per second and
//! applies what it says. It changes the speed of a job, never what the job looks at.
//!
//! A job slows down when programs have to wait *and* others use what they wait for. Pressure that only the job itself makes
//! harms nobody. Memory has no such condition: too little of it harms others, whoever uses it. When programs stand still
//! completely for a part of the time, the job pauses. After a pause it starts with one worker and gets the others one by one.
//!
//! Many servers do not have these waiting times: the kernels of RHEL and its relatives switch them off. There a job starts with
//! half of its workers, may read for half of the time and never gets more, and busy CPUs and disks stand for waiting programs.
//!
//! A pause is also a test: if the pressure on the disks ends at once, it was that of the job. Then the job goes on, and the next
//! pause for the disks has to wait, each time twice as long. Pauses have a bound: a job that would mostly stand still ends as
//! incomplete.

use std::collections::VecDeque;
use std::time::Duration;

use super::StopReason;
use super::budget::{Growth, Work};
use super::others::{OTHERS_DISK_BYTES, Others};
use super::reasons::ReasonCode;
use super::telemetry::{Pressure, Reading, Sample};

/// Part of the time in which some program waited, per mille, from which on a job slows down. Below half of it the server is calm.
pub const HIGH_CPU: u64 = 400;
pub const HIGH_DISK: u64 = 200;
pub const HIGH_MEMORY: u64 = 100;
/// Part of the time in which every program that could run waited, per mille, from which on a job pauses.
pub const SEVERE_DISK: u64 = 300;
pub const SEVERE_MEMORY: u64 = 50;
/// Without waiting times: part of the time in which the CPUs or the busiest disk worked, per mille, that counts like the values above.
pub const BUSY_CPU: u64 = 900;
pub const BUSY_DISK: u64 = 800;
/// Free memory below this, or below a tenth of all memory if that is less, slows a job down; below half of it a job pauses.
pub const FREE_MEMORY: u64 = 512 << 20;
/// Own memory from this part of the limit of the cgroup on, in percent, slows a job down.
pub const OWN_MEMORY: u64 = 85;
/// From this part on it ends as incomplete, before the kernel kills it: at once if programs of the cgroup wait for memory,
/// otherwise after so many samples as below.
pub const OWN_MEMORY_END: u64 = 95;
/// So many samples in a row, because one can be chance.
pub const SAMPLES: u32 = 3;
/// So long the server has to be calm before a job goes faster.
pub const COOLDOWN: Duration = Duration::from_secs(30);
/// At most this part of the samples of a calm time may be not calm, one of so many: short work that comes again and again, such as
/// monitoring. [`SAMPLES`] of them in a row, or a standstill, end the calm time.
pub const NOT_CALM: u32 = 3;
/// Longest pause, and longest time without a pause for the disks after pauses that proved to be needless.
pub const MAX_PAUSE: Duration = Duration::from_secs(15 * 60);
/// Pauses may take half of the time limit of the job; without a limit, half of its time so far, looked at after this time.
pub const PAUSES_COUNT_FROM: Duration = Duration::from_secs(30 * 60);

/// Part of the time in which the job may read, in percent, while the disks or the memory are short. As long as the disks stay
/// short it goes down step by step. The last value stays: a server that is always busy has to be scanned too.
pub const SHARES: [u64; 4] = [50, 25, 10, 5];
/// Time between two steps. A step is judged after [`SAMPLES`]: if the job then still gets more than this part, in percent, of what it
/// got from the disks before, the share did not work. Then the whole work on a file counts, and after that the next step is due
/// at once.
pub const STEP: Duration = Duration::from_secs(10);
pub const FELL: u64 = 90;
/// After a slow-down for memory: free memory that is enough, but not clearly, counts as calm after this time. Before that the job
/// itself may be what made the difference.
pub const ENOUGH: Duration = Duration::from_secs(5 * 60);

/// Part of the ideal gain that one more worker has to bring, in percent: from n to n + 1 workers at most 1/n can be gained.
pub const GAIN: u64 = 50;

/// One more worker on trial.
#[derive(Debug, Clone, Copy)]
struct Trial {
    since: Duration,
    /// Work per second before it.
    before: u64,
    /// The gain was seen once.
    seen: bool,
}

/// One sample at full speed.
#[derive(Debug, Clone, Copy)]
struct Second {
    at: Duration,
    /// Work so far, and whether files waited for a worker.
    done: u64,
    waited: bool,
    /// Per mille: how long programs waited for the disks, whoever made them wait, and how busy the CPUs were.
    disk: u64,
    busy: u64,
}

/// A time in which the server is calm, but for short exceptions.
#[derive(Debug, Default)]
struct Calm {
    since: Option<Duration>,
    /// Its samples, and how many of them were not calm.
    samples: u32,
    not_calm: u32,
    /// Samples up to now that were not calm, without one in between.
    in_a_row: u32,
}

impl Calm {
    /// Takes one sample. True: the server is calm, and has been for long enough. `hard`: this sample ends the calm time at once.
    fn long(&mut self, calm: bool, hard: bool, now: Duration) -> bool {
        self.in_a_row = if calm { 0 } else { self.in_a_row.saturating_add(1) };
        if hard || self.in_a_row >= SAMPLES {
            self.since = None;
        }
        let Some(since) = self.since else {
            if calm && !hard {
                (self.since, self.samples, self.not_calm) = (Some(now), 1, 0);
            }
            return false;
        };
        (self.samples, self.not_calm) = (self.samples.saturating_add(1), self.not_calm + u32::from(!calm));
        if !calm || now.saturating_sub(since) < COOLDOWN {
            return false;
        }
        let long = self.not_calm.saturating_mul(NOT_CALM) <= self.samples;
        if !long {
            // Too much of it was not calm. What comes now is judged alone.
            (self.since, self.samples, self.not_calm) = (Some(now), 1, 0);
        }
        long
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Full speed.
    Normal,
    /// Half of the workers, and a share of the time for reading unless only the CPUs are short.
    Slow,
    Paused,
    /// After a pause: one more worker and a quarter more of the time for reading at a time.
    Resuming,
}

#[derive(Debug)]
pub struct Controller {
    /// Workers at the start, at full speed, and now.
    start: usize,
    full: usize,
    workers: usize,
    state: State,
    /// Part of the time in which the job may read, in percent, and the highest one. 100: no bound.
    percent: u64,
    most: u64,
    /// The whole work counts, not only the reads.
    whole: bool,
    /// Bytes per second that the job got from the disks: since the last step, and before it.
    got: VecDeque<u64>,
    got_before: Option<u64>,
    /// Samples in a row with high and with severe pressure.
    high: u32,
    severe: u32,
    /// Since when every sample was calm: before one more worker is added. And the calm time before a job that is slow or paused goes on.
    calm_since: Option<Duration>,
    calm: Calm,
    /// Last step down or up.
    stepped: Duration,
    /// Begin of the job, its time limit, begin of the pause, and all earlier pauses together.
    started: Option<Duration>,
    limit: Option<Duration>,
    paused_at: Duration,
    paused: Duration,
    /// The pause is for the disks. When they may be a reason again, and how long that takes the next time.
    for_disk: bool,
    /// Samples since the pause began.
    pause_samples: u32,
    disk_from: Duration,
    disk_wait: Duration,
    needless: u64,
    /// It was slowed down because memory was short. Since when there is enough again, but not clearly.
    for_memory: bool,
    enough_since: Option<Duration>,
    /// The use of others cannot be seen on this storage, and programs waited for it: at most the first share, and no step further. Samples in
    /// a row with that waiting, and the time without it.
    unseen: bool,
    unseen_high: u32,
    unseen_calm: Calm,
    /// The kernel gives no waiting times.
    fallback: bool,
    /// Samples in a row in which the job was at the end of its memory.
    at_the_end: u32,
    /// How far it may grow; None: not at all. The worker on trial, and when the next one may come and how long that takes after a
    /// trial that failed.
    growth: Option<Growth>,
    trial: Option<Trial>,
    grow_from: Duration,
    grow_wait: Duration,
    /// How long after a slow-down no worker is added. Twice as long after each one that a job with more workers had.
    after_slow: Duration,
    /// The last seconds at full speed, and how long programs waited for the disks in the last sample.
    worked: VecDeque<Second>,
    disk_waited: u64,
    /// Waiting time so far, of some program: CPU, disk, memory; of all programs: disk, memory. Counted since the kernel started.
    before: [Reading<u64>; 5],
}

impl Controller {
    /// For a job with so many workers and this time limit.
    pub fn new(workers: usize, limit: Option<Duration>) -> Self {
        let zero = Duration::ZERO;
        Controller {
            start: workers.max(1),
            full: workers.max(1),
            workers: workers.max(1),
            state: State::Normal,
            percent: 100,
            most: 100,
            whole: false,
            got: VecDeque::new(),
            got_before: None,
            high: 0,
            severe: 0,
            calm_since: None,
            calm: Calm::default(),
            stepped: zero,
            started: None,
            limit,
            paused_at: zero,
            paused: zero,
            for_disk: false,
            pause_samples: 0,
            disk_from: zero,
            disk_wait: COOLDOWN,
            needless: 0,
            for_memory: false,
            enough_since: None,
            unseen: false,
            unseen_high: 0,
            unseen_calm: Calm::default(),
            fallback: false,
            at_the_end: 0,
            growth: None,
            trial: None,
            grow_from: zero,
            grow_wait: COOLDOWN,
            after_slow: COOLDOWN,
            worked: VecDeque::new(),
            disk_waited: 0,
            before: [Reading::Unknown; 5],
        }
    }

    /// The kernel gives no waiting times, so the job never gets more than half of its workers and of the time for reading.
    pub fn is_fallback(&self) -> bool {
        self.fallback
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Workers that may run. During a pause none does; this is the number that starts after it.
    pub fn workers(&self) -> usize {
        self.workers
    }

    /// Part of the time in which the job may read, in percent (None: no bound), and whether its whole work counts as reading.
    pub fn read_share(&self) -> (Option<u64>, bool) {
        (Some(self.percent).filter(|p| *p < 100), self.whole)
    }

    /// Bytes per second from the disks since the last step, once there are enough samples.
    fn got(&self) -> Option<u64> {
        (self.got.len() >= SAMPLES as usize).then(|| self.got.iter().sum::<u64>() / self.got.len() as u64)
    }

    /// Pauses that ended at once, because the pressure was that of the job.
    pub fn needless_pauses(&self) -> u64 {
        self.needless
    }

    /// All pauses so far.
    pub fn paused_for(&self, now: Duration) -> Duration {
        self.paused + if self.state == State::Paused { now.saturating_sub(self.paused_at) } else { Duration::ZERO }
    }

    /// Why the job has to end now as incomplete, if it has to.
    pub fn must_end(&self, now: Duration) -> Option<StopReason> {
        if self.at_the_end >= SAMPLES {
            return Some(StopReason::MemoryAbort);
        }
        self.gave_up(now).then_some(StopReason::PauseBound)
    }

    /// The job stood still for too long.
    fn gave_up(&self, now: Duration) -> bool {
        if self.state != State::Paused {
            return false;
        }
        let ran = now.saturating_sub(self.started.unwrap_or(now));
        let window = self.limit.or((ran >= PAUSES_COUNT_FROM).then_some(ran));
        now.saturating_sub(self.paused_at) >= MAX_PAUSE || window.is_some_and(|w| self.paused_for(now) > w / 2)
    }

    /// Look at the next sample, taken at `now`. Returns the reason if the state, the workers or the read share changed.
    pub fn step(&mut self, s: &Sample, now: Duration) -> Option<ReasonCode> {
        let first = self.started.is_none();
        self.started.get_or_insert(now);
        self.pause_samples = self.pause_samples.saturating_add(1);
        if let Reading::Known(n) = s.io.own_bytes_per_s {
            self.got.truncate(SAMPLES as usize - 1);
            self.got.push_front(n);
        }
        // Decided once: a kernel does not start to count while it runs.
        if first {
            let known = |p: Reading<Pressure>| p.is_known();
            self.fallback = !(known(s.cpu.pressure.host) && known(s.io.pressure.host) && known(s.memory.pressure.host));
            if self.fallback {
                // Half of what was set. The job started with less, to grow, but here it will not.
                self.full = self.growth.map_or(self.full.div_ceil(2), |g| g.set.div_ceil(2).min(g.most).max(1));
                (self.start, self.workers) = (self.full, self.full);
                (self.most, self.percent) = (SHARES[0], SHARES[0]);
            }
        }
        let others = Others::of(s);
        let [mut cpu, mut disk, mut memory, all_disk, mut all_memory] = self.waited(s);
        if self.fallback {
            let busiest = s.disks.iter().filter_map(|d| d.io.utilisation_permille.into_known()).max().unwrap_or(0);
            cpu = cpu.max(u64::from(s.cpu.busy_permille.into_known().unwrap_or(0)) * HIGH_CPU / BUSY_CPU);
            disk = disk.max(u64::from(busiest) * HIGH_DISK / BUSY_DISK);
        }
        let (short, very_short) = short_memory(s);
        self.at_the_end = match own_memory_reaches(s, OWN_MEMORY_END) {
            false => 0,
            true if s.memory.pressure.cgroup.and_then(|p| p.full).into_known().is_some_and(|p| p.avg10 > 0) => SAMPLES,
            true => self.at_the_end.saturating_add(1),
        };
        let barely = short == ENOUGH_MEMORY;
        self.enough_since = if barely { self.enough_since.or(Some(now)) } else { None };
        // A server that always has just enough must not keep the job slow for ever.
        let doubt = self.for_memory && self.state != State::Paused && self.enough_since.is_some_and(|t| now.saturating_sub(t) < ENOUGH);
        memory = memory.max(if barely && !doubt { 0 } else { short });
        all_memory = all_memory.max(very_short);
        // The first sample cannot compare anything yet. That is no sign of others.
        let of_others = |waited: u64, used: bool| if used && !first { waited } else { 0 };
        // Not known is neither nobody nor somebody. During a pause the job reads nothing, so what still waits is the work of others.
        let blind = !first && others.disk_bytes_per_s.is_none();
        let unseen = disk;
        self.disk_waited = disk;
        let disk = if blind && self.state != State::Paused { 0 } else { of_others(disk, others.use_disk()) };
        let all_disk = of_others(all_disk, others.use_disk());
        let signals = [
            (memory, HIGH_MEMORY, ReasonCode::MemoryPressureHigh),
            (disk, HIGH_DISK, ReasonCode::GroupContended),
            (of_others(cpu, others.use_cpu()), HIGH_CPU, ReasonCode::CpuContention),
        ];
        let high = signals.iter().find(|(n, limit, _)| n >= limit).map(|(_, _, code)| *code);
        let severe = if all_memory >= SEVERE_MEMORY {
            Some(ReasonCode::MemoryPressureHigh)
        } else {
            (all_disk >= SEVERE_DISK && now >= self.disk_from).then_some(ReasonCode::IoPressureCritical)
        };
        self.high = if high.is_some() { self.high.saturating_add(1) } else { 0 };
        self.severe = if severe.is_some() { self.severe.saturating_add(1) } else { 0 };
        let is_memory = |code: Option<ReasonCode>| code == Some(ReasonCode::MemoryPressureHigh);
        self.for_memory = (self.for_memory && self.state != State::Normal)
            || (is_memory(high) && self.high >= SAMPLES)
            || (is_memory(severe) && self.severe >= SAMPLES);
        let calm = signals.iter().all(|(n, limit, _)| *n < limit / 2);
        self.calm_since = if calm { self.calm_since.or(Some(now)) } else { None };
        let standstill = all_memory >= SEVERE_MEMORY || all_disk >= SEVERE_DISK;
        let calm_long = self.calm.long(calm, standstill || memory >= HIGH_MEMORY / 2, now);
        if let Some(code) = severe.filter(|_| self.severe >= SAMPLES && self.state != State::Paused) {
            if self.state == State::Normal {
                self.end_growth();
            }
            (self.state, self.paused_at, self.for_disk) = (State::Paused, now, code == ReasonCode::IoPressureCritical);
            (self.workers, self.pause_samples) = (1, 0);
            return Some(code);
        }
        if blind
            && self.state != State::Paused
            && let Some(code) = self.unseen_storage(unseen, standstill, now)
        {
            return Some(code);
        }
        match (self.state, high) {
            (State::Normal, Some(code)) if self.high >= SAMPLES => return Some(self.slow_down(code, now)),
            // The neighbour is back.
            (State::Resuming, Some(code)) if self.high >= SAMPLES => return Some(self.slow_down(code, now)),
            // It was slow for the CPUs, and now the disks or the memory are short too.
            (State::Slow, Some(code)) if self.high >= SAMPLES && self.percent > SHARES[0] && code != ReasonCode::CpuContention => {
                return Some(self.slow_down(code, now));
            }
            (State::Slow, Some(_)) if disk >= HIGH_DISK && self.high >= SAMPLES => {
                return self.read_less(now).then_some(ReasonCode::GroupContended);
            }
            // From far down it goes up step by step.
            (State::Slow, _) if calm_long && self.percent < SHARES[0] => {
                (self.state, self.stepped, self.percent) = (State::Resuming, now, (self.percent + 25).min(self.most));
            }
            (State::Slow, _) if calm_long => {
                (self.state, self.workers, self.percent, self.whole) = (State::Normal, self.full, self.most, false);
            }
            (State::Paused, _) if self.for_disk && calm && self.pause_samples <= SAMPLES => {
                let workers = if blind { self.full } else { self.full.div_ceil(2) };
                self.end_pause(now, State::Slow, workers, SHARES[0]);
                self.needless += 1;
                self.disk_from = now + self.disk_wait;
                self.disk_wait = (self.disk_wait * 2).min(MAX_PAUSE);
            }
            (State::Paused, _) if calm_long => self.end_pause(now, State::Resuming, 1, 25),
            (State::Resuming, None) if now.saturating_sub(self.stepped) >= COOLDOWN => {
                (self.workers, self.stepped) = ((self.workers + 1).min(self.full), now);
                self.percent = (self.percent + 25).min(self.most);
            }
            _ => return (first && self.fallback).then_some(ReasonCode::TelemetryUnavailable),
        }
        if self.state == State::Resuming && self.workers == self.full && self.percent == self.most {
            (self.state, self.whole) = (State::Normal, false);
        }
        Some(ReasonCode::DeviceRecovered)
    }

    /// Programs wait for storage where nobody can tell whose work that is. The job itself can be the cause, so it goes to the first share
    /// and no further, with all its workers.
    fn unseen_storage(&mut self, waited: u64, standstill: bool, now: Duration) -> Option<ReasonCode> {
        self.unseen_high = if waited >= HIGH_DISK { self.unseen_high.saturating_add(1) } else { 0 };
        let calm_long = self.unseen_calm.long(waited < HIGH_DISK / 2, standstill, now);
        if !self.unseen && self.unseen_high >= SAMPLES {
            (self.unseen, self.most) = (true, SHARES[0]);
            if self.percent > self.most {
                self.percent = self.most;
                return Some(ReasonCode::GroupContended);
            }
        } else if self.unseen && calm_long {
            self.unseen = false;
            if !self.fallback {
                self.most = 100;
            }
            if self.state == State::Normal && self.percent < self.most {
                self.percent = self.most;
                return Some(ReasonCode::DeviceRecovered);
            }
        }
        None
    }

    pub fn allow_growth(&mut self, g: Growth) {
        self.growth = Some(g);
    }

    /// One more worker, if files wait for one, the server is calm and has room, or the last one back if the job is not faster with it.
    /// To be asked after [`Controller::step`] changed nothing.
    pub fn grow(&mut self, s: &Sample, work: Work, now: Duration) -> Option<ReasonCode> {
        let g = self.growth.filter(|_| !self.fallback)?;
        if self.state != State::Normal {
            self.worked.clear();
            self.grow_from = self.grow_from.max(now + self.after_slow);
            return None;
        }
        // Not known is busy.
        let busy = s.cpu.busy_permille.into_known().map_or(1000, u64::from);
        self.worked.push_back(Second { at: now, done: work.done, waited: work.queued > 0, disk: self.disk_waited, busy });
        while self.worked.front().is_some_and(|w| now.saturating_sub(w.at) > COOLDOWN) {
            self.worked.pop_front();
        }
        let first = *self.worked.front()?;
        let seconds = now.saturating_sub(first.at).as_millis() as u64;
        // Samples can come a little late.
        if seconds < COOLDOWN.as_millis() as u64 * 9 / 10 {
            return None;
        }
        let rate = work.done.saturating_sub(first.done).saturating_mul(1000) / seconds;
        let average = |f: fn(&Second) -> u64| self.worked.iter().map(f).sum::<u64>() / self.worked.len() as u64;
        // The job alone can make the disks so slow that its neighbour gets too little to be noticed.
        let disk_waits = average(|w| w.disk) >= HIGH_DISK;
        // With files that wait for a worker in nearly every sample: otherwise something else is the limit.
        let short_of_workers = self.worked.iter().filter(|w| w.waited).count() * 10 >= self.worked.len() * 9;
        if let Some(t) = self.trial {
            if now.saturating_sub(t.since) < COOLDOWN {
                return None;
            }
            let n = self.full.saturating_sub(1).max(1) as u64;
            let gain = u128::from(rate) * u128::from(100 * n) >= u128::from(t.before) * u128::from(100 * n + GAIN);
            if disk_waits || !gain || !short_of_workers {
                self.trial = None;
                self.full = n as usize;
                self.workers = self.full;
                self.put_off(now);
                return Some(if disk_waits { ReasonCode::IoLatencyIncreased } else { ReasonCode::NoMarginalGain });
            }
            if !t.seen {
                // Once can be chance.
                self.trial = Some(Trial { since: now, seen: true, ..t });
                self.worked.drain(..self.worked.len() - 1);
                return None;
            }
            self.trial = None;
            self.grow_wait = COOLDOWN;
        }
        // Where the use of others cannot be seen, nobody can tell what one more worker does to them.
        let blind = Others::of(s).disk_bytes_per_s.is_none();
        let calm_long = !blind && self.calm_since.is_some_and(|t| now.saturating_sub(t) >= COOLDOWN);
        let one = 1000 / g.cpus.max(1) as u64;
        let room = !disk_waits && average(|w| w.busy) + one <= 1000 && room_for(s, g.worker_bytes.saturating_mul(self.full as u64 + 1));
        if self.full >= g.most || now < self.grow_from || !calm_long || !short_of_workers || !room {
            return None;
        }
        self.full += 1;
        self.workers = self.full;
        self.trial = Some(Trial { since: now, before: rate, seen: false });
        self.worked.drain(..self.worked.len() - 1);
        Some(ReasonCode::IoHeadroomAvailable)
    }

    /// No further worker for a while, each time twice as long.
    fn put_off(&mut self, now: Duration) {
        self.worked.clear();
        self.grow_from = now + self.grow_wait;
        self.grow_wait = (self.grow_wait * 2).min(MAX_PAUSE);
    }

    /// Full speed ends for others: half of the workers without the one on trial is what is left, but never less than at the start. Every
    /// further one has to prove itself again. Returns the half.
    fn end_growth(&mut self) -> usize {
        if self.full > self.start {
            self.after_slow = (self.after_slow * 2).min(MAX_PAUSE);
        }
        let half = (self.full - usize::from(self.trial.take().is_some())).div_ceil(2);
        self.full = half.max(self.start);
        half
    }

    /// Never faster than now.
    fn slow_down(&mut self, code: ReasonCode, now: Duration) -> ReasonCode {
        let half = match self.state {
            State::Normal => self.end_growth(),
            // It has its half already.
            State::Slow => self.workers,
            State::Paused | State::Resuming => self.full.div_ceil(2),
        };
        (self.state, self.workers) = (State::Slow, self.workers.min(half));
        if code != ReasonCode::CpuContention {
            self.percent = self.percent.min(SHARES[0]);
        }
        self.judge_from(now);
        code
    }

    /// The disks are still short: the next step if it is due. False: nothing changed.
    fn read_less(&mut self, now: Duration) -> bool {
        // What the job gets is too little to matter, or not known: only the time counts.
        let useless = match (self.got_before, self.got()) {
            (Some(before), Some(got)) => got >= OTHERS_DISK_BYTES && got.saturating_mul(100) > before.saturating_mul(FELL),
            _ => false,
        };
        if useless && !self.whole {
            self.whole = true;
        } else if let Some(next) = SHARES.iter().find(|p| **p < self.percent)
            && (useless || now.saturating_sub(self.stepped) >= STEP)
        {
            self.percent = *next;
        } else {
            return false;
        }
        self.judge_from(now);
        true
    }

    fn judge_from(&mut self, now: Duration) {
        (self.got_before, self.stepped) = (self.got(), now);
        self.got.clear();
    }

    fn end_pause(&mut self, now: Duration, state: State, workers: usize, percent: u64) {
        self.paused = self.paused_for(now);
        (self.state, self.workers, self.percent, self.stepped) = (state, workers, percent, now);
    }

    /// Per mille of the time since the last sample in which programs waited, in the order of `before`. The first sample has
    /// only the average of the kernel. A value that is missing gives no reason to slow down here.
    fn waited(&mut self, s: &Sample) -> [u64; 5] {
        let ms = s.quality.interval_ms;
        let (cpu, disk, memory) = (s.cpu.pressure.host, s.io.pressure.host, s.memory.pressure.host);
        let some = |p: Pressure| Reading::Known(p.some);
        let all = |p: Pressure| p.full;
        let lines = [cpu.and_then(some), disk.and_then(some), memory.and_then(some), disk.and_then(all), memory.and_then(all)];
        let mut out = [0; 5];
        for ((out, before), line) in out.iter_mut().zip(&mut self.before).zip(lines) {
            let total = line.map(|p| p.total_us);
            let exact = total.zip_with(*before, u64::checked_sub).and_then(Reading::parsed).zip_with(ms, |us, ms| us / ms.max(1));
            *before = total;
            *out = exact.into_known().or(line.into_known().map(|p| u64::from(p.avg10) / 10)).unwrap_or(0).min(1000);
        }
        out
    }
}

/// Why a job should not start now: the server is in a state in which a running job would pause. The averages of 60 seconds count,
/// not a moment. Below that level a job starts and is slow, because a server that is always busy has to be scanned too. The job
/// has not begun, so whatever the server does is the work of others. A value that is missing is no reason.
pub fn too_loaded(s: &Sample) -> Option<&'static str> {
    let all = |p: Reading<Pressure>| p.and_then(|p| p.full).into_known().map_or(0, |p| u64::from(p.avg60) / 10);
    if all(s.memory.pressure.host) >= SEVERE_MEMORY {
        return Some("programs stand still because memory is short");
    }
    if short_memory(s).1 > 0 {
        return Some("very little memory is free");
    }
    (all(s.io.pressure.host) >= SEVERE_DISK).then_some("programs stand still because the disks are overloaded")
}

/// The value of [`short_memory`] for enough, but not clearly: not high, and not calm.
const ENOUGH_MEMORY: u64 = HIGH_MEMORY / 2;

/// Too little memory as if it were waiting time: the values for slower and for a pause.
fn short_memory(s: &Sample) -> (u64, u64) {
    let m = &s.memory;
    let mut out = (0, 0);
    if let (Reading::Known(free), Reading::Known(all)) = (m.available_bytes, m.total_bytes) {
        let low = FREE_MEMORY.min(all / 10);
        out = match free {
            n if n < low / 2 => (HIGH_MEMORY, SEVERE_MEMORY),
            n if n < low => (HIGH_MEMORY, 0),
            // Enough, but not calm.
            n if n < low + low / 2 => (ENOUGH_MEMORY, 0),
            _ => (0, 0),
        };
    }
    // A limit that cannot be read is not known here; the check before the scan says so.
    if own_memory_reaches(s, OWN_MEMORY) {
        out.0 = HIGH_MEMORY;
    }
    out
}

/// Whether one more worker leaves the server its reserve: 512 MiB or a tenth of the memory, whichever is more, but at most half of it.
/// What is not known is no room.
fn room_for(s: &Sample, bytes: u64) -> bool {
    let m = &s.memory;
    let (Reading::Known(free), Reading::Known(all)) = (m.available_bytes, m.total_bytes) else { return false };
    let reserve = FREE_MEMORY.max(all / 10).min(all / 2);
    let in_cgroup = match (m.own_bytes, m.cgroup_max_bytes) {
        (_, Reading::Unlimited | Reading::Unsupported) => true,
        (Reading::Known(own), Reading::Known(max)) => {
            u128::from(own.saturating_add(bytes)) * 100 < u128::from(max) * u128::from(OWN_MEMORY)
        }
        _ => false,
    };
    free >= reserve.saturating_add(bytes) && in_cgroup
}

/// The job itself uses this part, in percent, of what its cgroup may use.
fn own_memory_reaches(s: &Sample, percent: u64) -> bool {
    match (s.memory.own_bytes, s.memory.cgroup_max_bytes) {
        (Reading::Known(own), Reading::Known(max)) => u128::from(own) * 100 >= u128::from(max) * u128::from(percent),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::telemetry::tests::full;
    use crate::governor::telemetry::{DeviceClass, DiskSample, IoValues, PressureLine, PressurePair};

    const MEMORY: ReasonCode = ReasonCode::MemoryPressureHigh;
    const DISK: ReasonCode = ReasonCode::IoPressureCritical;
    const BETTER: ReasonCode = ReasonCode::DeviceRecovered;

    /// A reason, and the state and workers after it.
    type Change = (ReasonCode, State, usize);

    /// A server that is sampled each second.
    struct Server {
        c: Controller,
        total: [u64; 5],
        now: u64,
        /// Use by others: CPU per mille, disk requests per second.
        others: (u32, u64),
        /// Bytes per second that the job gets from the disk.
        got: u64,
        /// Free memory in MiB, of 8 GiB.
        free: u64,
        /// Bytes per second that others get from the disk, and whether the cgroup counts the requests of the job.
        other_bytes: u64,
        counted: bool,
        /// Whether the disk of the files is known.
        known: bool,
        /// Work of the job so far.
        done: u64,
    }

    impl Server {
        fn new(workers: usize, others: (u32, u64)) -> Self {
            let mut s = Server {
                c: Controller::new(workers, None),
                total: [0; 5],
                now: 0,
                others,
                got: 5000,
                free: 4096,
                other_bytes: 0,
                counted: true,
                known: true,
                done: 0,
            };
            assert_eq!(s.second([0; 3]), None);
            s
        }

        /// One second in which some program waited for this part of it, per mille: CPU, disk, memory.
        fn second(&mut self, [cpu, disk, memory]: [u64; 3]) -> Option<Change> {
            self.all([cpu, disk, memory, 0, 0])
        }

        /// The same, and all programs waited: disk, memory.
        fn all(&mut self, waited: [u64; 5]) -> Option<Change> {
            let s = self.look(waited);
            let code = self.c.step(&s, Duration::from_secs(self.now))?;
            Some((code, self.c.state(), self.c.workers()))
        }

        /// `n` seconds of a job that may grow, with so many files that wait, and work per second for a number of workers.
        fn works(&mut self, n: u32, waited: [u64; 3], queued: usize, speed: impl Fn(usize) -> u64) -> Vec<Change> {
            let [cpu, disk, memory] = waited;
            let mut one = || {
                let (s, now) = (self.look([cpu, disk, memory, 0, 0]), Duration::from_secs(self.now));
                self.done += speed(self.c.workers());
                let work = Work { done: self.done, queued };
                let code = self.c.step(&s, now).or_else(|| self.c.grow(&s, work, now))?;
                Some((code, self.c.state(), self.c.workers()))
            };
            (0..n).filter_map(|_| one()).collect()
        }

        /// The next second.
        fn look(&mut self, waited: [u64; 5]) -> Sample {
            self.now += 1;
            let mut s = full();
            s.quality.interval_ms = Reading::Known(1000);
            s.memory.available_bytes = Reading::Known(self.free << 20);
            for (total, waited) in self.total.iter_mut().zip(waited) {
                *total += waited * 1000;
            }
            let line = |i: usize| PressureLine { total_us: self.total[i], ..PressureLine::default() };
            let pair = |some, full| PressurePair { host: Reading::Known(Pressure { some, full }), cgroup: Reading::Unsupported };
            s.cpu.pressure = pair(line(0), Reading::Unsupported);
            (s.io.pressure, s.memory.pressure) = (pair(line(1), Reading::Known(line(3))), pair(line(2), Reading::Known(line(4))));
            (s.cpu.own_permille, s.cpu.busy_permille) = (Reading::Known(300), Reading::Known(300 + self.others.0));
            let mut io = IoValues::all(&Reading::<()>::Unknown);
            (io.read_bytes_per_s, io.write_bytes_per_s) = (Reading::Known(self.got + self.other_bytes), Reading::Known(0));
            io.requests_per_s = Reading::Known(100 + self.others.1);
            (s.io.own_bytes_per_s, s.io.own_requests_per_s) = (Reading::Known(self.got), Reading::Known(100));
            if !self.counted {
                s.io.own_requests_per_s = Reading::Unsupported;
            }
            let disk = DiskSample { major: 8, minor: 0, class: DeviceClass::Hdd, io };
            s.disks = self.known.then_some(disk).into_iter().collect();
            s
        }

        fn seconds(&mut self, n: u32, waited: [u64; 3]) -> Vec<Change> {
            (0..n).filter_map(|_| self.second(waited)).collect()
        }

        fn for_all(&mut self, n: u32, disk: u64, memory: u64) -> Vec<Change> {
            (0..n).filter_map(|_| self.all([0, disk, memory, disk, memory])).collect()
        }
    }

    #[test]
    fn three_samples_of_pressure_while_others_work_halve_the_workers() {
        for (waited, others, code) in [
            ([400, 0, 0], (250, 0), ReasonCode::CpuContention),
            ([0, 200, 0], (0, 20), ReasonCode::GroupContended),
            ([0, 0, 100], (0, 0), ReasonCode::MemoryPressureHigh),
        ] {
            for (workers, half) in [(8, 4), (5, 3), (1, 1)] {
                let mut s = Server::new(workers, others);
                assert_eq!(s.seconds(2, waited), []);
                assert_eq!(s.second(waited), Some((code, State::Slow, half)));
                assert!(s.seconds(100, waited).iter().all(|c| *c == (code, State::Slow, half)), "one step of the workers only");
            }
            // Not in a row: chance.
            let mut s = Server::new(4, others);
            for _ in 0..20 {
                assert_eq!((s.seconds(2, waited), s.second([0; 3])), (vec![], None));
            }
        }
    }

    #[test]
    fn pressure_of_the_job_alone_changes_nothing_and_does_not_hide_a_neighbour() {
        let mut s = Server::new(4, (0, 0));
        assert_eq!(s.seconds(100, [1000, 1000, 0]), []);
        // The job uses the server as before, and now others do too.
        s.others = (300, 0);
        assert_eq!(s.seconds(3, [1000, 1000, 0]), [(ReasonCode::CpuContention, State::Slow, 2)]);
    }

    #[test]
    fn without_a_count_of_requests_the_job_does_not_slow_down_for_itself() {
        // Nobody else, but the disk waits for the job: 5000 requests that nobody can assign.
        let mut s = Server::new(4, (0, 5000));
        (s.counted, s.got) = (false, 50 << 20);
        assert_eq!(s.seconds(120, [0, 220, 0]), []);
        // A neighbour with 300 KiB per second.
        s.other_bytes = 300 << 10;
        assert_eq!(s.seconds(3, [0, 220, 0]), [(ReasonCode::GroupContended, State::Slow, 2)]);
    }

    /// Network storage: whose work the waiting is cannot be seen.
    #[test]
    fn on_unknown_storage_the_job_reads_half_of_the_time_and_never_less() {
        let mut s = Server::new(4, (300, 0));
        s.known = false;
        let half = [(ReasonCode::GroupContended, State::Normal, 4)];
        assert_eq!((s.seconds(600, [0, 220, 0]), s.c.read_share()), (half.to_vec(), (Some(50), false)));
        // It hides no other reason, and does not keep the job slow for that one.
        assert_eq!(s.seconds(3, [500, 220, 0]), [(ReasonCode::CpuContention, State::Slow, 2)]);
        assert_eq!((s.seconds(31, [0, 220, 0]), s.c.read_share()), (vec![(BETTER, State::Normal, 4)], (Some(50), false)));
        // No waiting any more: full speed.
        assert_eq!((s.seconds(31, [0; 3]), s.c.read_share()), (vec![(BETTER, State::Normal, 4)], (None, false)));
    }

    #[test]
    fn on_unknown_storage_a_standstill_of_all_pauses_the_job() {
        let mut s = Server::new(4, (0, 0));
        s.known = false;
        // The waiting ends with the reads of the job, so it was its own: with all workers, half of the time.
        assert_eq!(s.for_all(3, 400, 0), [(DISK, State::Paused, 1)]);
        assert_eq!((s.second([0; 3]), s.c.read_share().0, s.c.needless_pauses()), (Some((BETTER, State::Slow, 4)), Some(50), 1));
        // It goes on without the job: the work of others, and the pause stays.
        let mut s = Server::new(4, (0, 0));
        s.known = false;
        assert_eq!(s.for_all(120, 400, 0), [(DISK, State::Paused, 1)]);
        assert_eq!(s.c.needless_pauses(), 0);
    }

    #[test]
    fn the_first_sample_compares_nothing_and_is_no_sign_of_others() {
        let mut busy = full();
        let wait = PressureLine { avg10: 9000, ..PressureLine::default() };
        let p = Reading::Known(Pressure { some: wait, full: Reading::Known(wait) });
        (busy.cpu.pressure.host, busy.io.pressure.host) = (p, p);
        let mut first = busy.clone();
        (first.cpu.busy_permille, first.io.own_bytes_per_s) = (Reading::Unknown, Reading::Unknown);
        // Later the job proves to be alone.
        let mut io = IoValues::all(&Reading::<()>::Unknown);
        (io.read_bytes_per_s, io.write_bytes_per_s, io.requests_per_s) = (Reading::Known(0), Reading::Known(0), Reading::Known(0));
        busy.disks = vec![DiskSample { major: 8, minor: 0, class: DeviceClass::Hdd, io }];
        let mut c = Controller::new(4, None);
        for t in 1..10 {
            assert_eq!(c.step(if t == 1 { &first } else { &busy }, Duration::from_secs(t)), None);
            assert_eq!((c.high, c.severe), (0, 0), "second {t}");
        }
    }

    #[test]
    fn full_speed_comes_back_after_thirty_calm_seconds() {
        let mut s = Server::new(4, (300, 50));
        s.seconds(3, [500, 0, 0]);
        assert_eq!(s.c.state(), State::Slow);
        // Below the limit, but not calm.
        assert_eq!(s.seconds(100, [200, 0, 0]), []);
        assert_eq!(s.seconds(30, [199, 99, 49]), []);
        assert_eq!(s.second([0, 100, 0]), None, "never in a second that is not calm");
        assert_eq!(s.second([0; 3]), Some((BETTER, State::Normal, 4)));
        assert_eq!(s.seconds(3, [500, 0, 0]).len(), 1, "and again");
    }

    /// A job that is slow for the CPUs, on a server where others use a CPU for `on` seconds, then not for `off`, for so long.
    fn slow_beside(on: u64, off: u64, disk: bool, seconds: u64) -> (Server, Vec<Change>) {
        let high = if disk { [0, 250, 0] } else { [900, 0, 0] };
        let mut s = Server::new(4, (300, 50));
        s.seconds(3, [500, 0, 0]);
        assert_eq!((s.second([0; 3]), s.c.state()), (None, State::Slow));
        let seen = (0..seconds).filter_map(|t| s.second(if t % (on + off) < on { high } else { [0; 3] })).collect();
        (s, seen)
    }

    /// Work of others that is too short to slow a job down does not keep it slow either, and does not slow it down again.
    #[test]
    fn short_work_again_and_again_does_not_keep_a_job_slow() {
        for disk in [false, true] {
            for on in [1, 2] {
                let (s, seen) = slow_beside(on, 10 - on, disk, 45);
                assert_eq!((s.c.state(), seen), (State::Normal, vec![(BETTER, State::Normal, 4)]), "{on} s of 10");
                assert_eq!(slow_beside(on, 10 - on, disk, 1000).1.len(), 1, "no change after that");
            }
            // Too much of the time, or three seconds in a row.
            for (on, off) in [(1, 1), (2, 2), (2, 3), (3, 7), (3, 27)] {
                let (s, seen) = slow_beside(on, off, disk, 1000);
                assert_eq!((s.c.state(), s.c.workers()), (State::Slow, 2), "{on} s of {}", on + off);
                assert!(!seen.iter().any(|c| c.1 == State::Normal), "{seen:?}");
            }
        }
        // After such a time the calm that follows counts alone.
        let (mut s, _) = slow_beside(2, 2, false, 200);
        let before = s.now;
        while s.c.state() != State::Normal {
            assert!(s.second([0; 3]).is_none_or(|c| c.1 == State::Normal) && s.now < before + 62);
        }
    }

    #[test]
    fn a_standstill_or_too_little_memory_ends_the_calm_time_at_once() {
        for hard in [[0, 300, 0, 300, 0], [0, 0, 50, 0, 50], [0, 0, 50, 0, 0]] {
            let mut s = slow_beside(1, 9, false, 25).0;
            assert_eq!(s.all(hard), None);
            assert_eq!(s.seconds(30, [0; 3]), [], "{hard:?}");
            assert_eq!(s.second([0; 3]), Some((BETTER, State::Normal, 4)), "{hard:?}");
        }
    }

    #[test]
    fn short_work_of_others_does_not_make_a_pause_longer() {
        let mut s = Server::new(3, (300, 50));
        s.for_all(10, 400, 0);
        assert_eq!(s.c.state(), State::Paused);
        let seen: Vec<Change> = (1..=40).filter_map(|t| s.second(if t % 10 == 0 { [900, 0, 0] } else { [0; 3] })).collect();
        assert_eq!(seen, [(BETTER, State::Resuming, 1)]);
        // On storage where nobody can be seen: the bound of the reading ends too.
        let mut s = Server::new(4, (300, 0));
        s.known = false;
        s.seconds(3, [0, 220, 0]);
        assert_eq!(s.c.read_share(), (Some(50), false));
        for t in 1..=40 {
            s.second([0, if t % 10 == 0 { 220 } else { 0 }, 0]);
        }
        assert_eq!(s.c.read_share(), (None, false));
    }

    /// A server that always has a little more than the level, which is 512 MiB here.
    #[test]
    fn little_free_memory_that_is_enough_never_keeps_the_job_slow_for_ever() {
        // Slow because of the CPUs: the memory is no reason to stay slow.
        let mut s = Server::new(4, (300, 0));
        s.free = 600;
        assert_eq!(s.seconds(3, [500, 0, 0]), [(ReasonCode::CpuContention, State::Slow, 2)]);
        assert_eq!(s.seconds(31, [0; 3]), [(BETTER, State::Normal, 4)]);
        // Slow because of the memory: not at once, because the job itself may have made the difference.
        s.free = 500;
        assert_eq!(s.seconds(3, [0; 3]), [(MEMORY, State::Slow, 2)]);
        s.free = 600;
        assert_eq!(s.seconds(300, [0; 3]), []);
        assert_eq!(s.seconds(40, [0; 3]), [(BETTER, State::Normal, 4)]);
        // Clearly enough: after the usual time.
        s.free = 500;
        assert_eq!(s.seconds(3, [0; 3]).len(), 1);
        s.free = 800;
        assert_eq!(s.seconds(31, [0; 3]), [(BETTER, State::Normal, 4)]);
    }

    /// A job that stands still cannot be what makes the difference, and the time of a pause is limited.
    #[test]
    fn a_pause_for_memory_ends_as_soon_as_there_is_enough() {
        let mut s = Server::new(4, (0, 0));
        s.free = 200;
        assert_eq!(s.seconds(3, [0; 3]), [(MEMORY, State::Paused, 1)]);
        s.free = 600;
        assert_eq!(s.seconds(31, [0; 3]), [(BETTER, State::Resuming, 1)]);
    }

    const MORE: ReasonCode = ReasonCode::IoHeadroomAvailable;
    const NO_GAIN: ReasonCode = ReasonCode::NoMarginalGain;

    /// Two workers that may become `most`, on a server with 4 CPUs.
    fn may_grow(most: usize) -> Server {
        let mut s = Server::new(2, (0, 0));
        s.c.allow_growth(Growth { set: 2, most, cpus: 4, worker_bytes: 32 << 20 });
        s
    }

    #[test]
    fn one_more_worker_at_a_time_as_long_as_the_job_gets_faster() {
        // Four workers are as fast as this disk.
        let speed = |n: usize| 1_000_000 * n.min(4) as u64;
        let mut s = may_grow(8);
        let up = |n| (MORE, State::Normal, n);
        assert_eq!(s.works(28, [0; 3], 9, speed), [], "not before thirty calm seconds");
        assert_eq!(s.works(160, [0; 3], 9, speed), [up(3), up(4), up(5), (NO_GAIN, State::Normal, 4)]);
        // The next trial comes later, and then twice as late.
        assert_eq!(s.works(35, [0; 3], 9, speed), [up(5)]);
        assert_eq!(s.works(30, [0; 3], 9, speed), [(NO_GAIN, State::Normal, 4)]);
        assert_eq!(s.works(45, [0; 3], 9, speed), []);
        assert_eq!(s.works(15, [0; 3], 9, speed), [up(5)]);
        // Never above the most.
        assert_eq!(may_grow(3).works(300, [0; 3], 9, |n| n as u64 * 1_000_000), [up(3)]);
    }

    #[test]
    fn half_of_the_ideal_gain_is_enough_and_less_is_not() {
        // From 2 to 3 workers at most 50 % more.
        for (third, kept, seconds) in [(1260, true, 100), (1240, false, 65)] {
            let mut s = may_grow(3);
            let changes = s.works(seconds, [0; 3], 9, |n| if n == 3 { third } else { 1000 });
            assert_eq!((changes.len(), s.c.workers()), if kept { (1, 3) } else { (2, 2) }, "{third}");
        }
    }

    #[test]
    fn no_growth_without_waiting_files_memory_cpu_or_permission() {
        let speed = |n: usize| 1_000_000 * n as u64;
        assert_eq!(may_grow(8).works(100, [0; 3], 0, speed), [], "no file waits");
        assert_eq!(Server::new(2, (0, 0)).works(100, [0; 3], 9, speed), [], "not allowed for this job");
        // The reserve is a tenth of 8 GiB, and each of three workers can still need 32 MiB.
        for (free, n) in [(915, 0), (916, 1)] {
            let mut s = may_grow(3);
            s.free = free;
            assert_eq!(s.works(60, [0; 3], 9, speed).len(), n, "{free} MiB free");
        }
        // 300 of 1000 are used by the job; one of four CPUs has to be free.
        for (others, n) in [(451, 0), (450, 1)] {
            let mut s = may_grow(3);
            s.others.0 = others;
            assert_eq!(s.works(60, [0; 3], 9, speed).len(), n, "{others}");
        }
        // One quiet second does not make a CPU free.
        let mut s = may_grow(3);
        s.others.0 = 700;
        assert_eq!(s.works(28, [0; 3], 9, speed), []);
        s.others.0 = 0;
        assert_eq!(s.works(5, [0; 3], 9, speed), [], "the average counts");
        let mut s = may_grow(3);
        s.known = false;
        assert_eq!(s.works(100, [0; 3], 9, speed), [], "storage where others cannot be seen");
        // Without waiting times of the kernel nobody can tell what one more worker does to others.
        let mut c = Controller::new(4, None);
        c.allow_growth(Growth { set: 4, most: 8, cpus: 8, worker_bytes: 0 });
        for t in 1..200 {
            let (mut s, now) = (full(), Duration::from_secs(t));
            s.io.pressure.host = Reading::Unsupported;
            c.step(&s, now);
            assert_eq!(c.grow(&s, Work { done: t * 1000, queued: 9 }, now), None);
        }
        assert_eq!(c.workers(), 2);
    }

    /// All workers can need their memory later, also those that were added before.
    #[test]
    fn the_memory_of_all_workers_has_to_fit_not_only_that_of_the_new_one() {
        let mut s = may_grow(8);
        // The reserve of 820 MiB and five times 32 MiB.
        s.free = 980;
        s.works(600, [0; 3], 9, |n| 1_000_000 * n as u64);
        assert_eq!(s.c.workers(), 5);
    }

    /// The job alone can make a disk so slow that its neighbour gets too little to be noticed.
    #[test]
    fn no_growth_while_programs_wait_for_the_disk_whoever_makes_it_wait() {
        let speed = |n: usize| 1_000_000 * n as u64;
        assert_eq!(may_grow(8).works(300, [0, HIGH_DISK, 0], 9, speed), []);
        assert_eq!(may_grow(3).works(60, [0, HIGH_DISK - 1, 0], 9, speed).len(), 1);
        // The new worker makes the disk wait: it goes again, although the job is faster.
        let mut s = may_grow(8);
        assert_eq!(s.works(33, [0; 3], 9, speed), [(MORE, State::Normal, 3)]);
        assert_eq!(s.works(33, [0, 300, 0], 9, speed), [(ReasonCode::IoLatencyIncreased, State::Normal, 2)]);
    }

    #[test]
    fn a_worker_stays_only_if_the_gain_is_seen_twice() {
        let mut s = may_grow(3);
        assert_eq!(s.works(33, [0; 3], 9, |_| 1000), [(MORE, State::Normal, 3)]);
        assert_eq!(s.works(33, [0; 3], 9, |_| 2000), [], "once can be chance");
        assert_eq!(s.works(33, [0; 3], 9, |_| 1000), [(NO_GAIN, State::Normal, 2)]);
    }

    #[test]
    fn after_a_slow_down_every_worker_has_to_prove_itself_again() {
        let speed = |n: usize| 1_000_000 * n as u64;
        let mut s = may_grow(8);
        s.works(600, [0; 3], 9, speed);
        assert_eq!(s.c.workers(), 8);
        s.others.0 = 300;
        assert_eq!(s.works(4, [500, 0, 0], 9, speed), [(ReasonCode::CpuContention, State::Slow, 4)]);
        assert_eq!(s.works(32, [0; 3], 9, speed), [(BETTER, State::Normal, 4)], "what is left, not all eight");
        assert_eq!(s.works(55, [0; 3], 9, speed), [], "and not at once");
        assert_eq!(s.works(100, [0; 3], 9, speed), [(MORE, State::Normal, 5), (MORE, State::Normal, 6)]);
        // The same after a pause.
        s.others.1 = 50;
        s.for_all(3, 400, 0);
        assert_eq!(s.c.state(), State::Paused);
        s.others.0 = 0;
        s.works(400, [0; 3], 0, speed);
        assert_eq!((s.c.state(), s.c.workers()), (State::Normal, 3));
    }

    /// A neighbour that suffers only when more than four workers ran for a while, so after each of them was accepted: the job must not go up
    /// and down all the time.
    #[test]
    fn growth_that_harms_a_neighbour_is_tried_again_more_and_more_seldom() {
        let mut s = may_grow(8);
        s.others.0 = 300;
        let slowed = |s: &mut Server, seconds: u32| {
            let mut above = 0;
            let mut one = |s: &mut Server| {
                above = if s.c.workers() > 4 { above + 1 } else { 0 };
                let cpu = if above > 100 { 500 } else { 0 };
                s.works(1, [cpu, 0, 0], 9, |n| 1_000_000 * n as u64)
            };
            (0..seconds).flat_map(|_| one(s)).filter(|c| c.0 == ReasonCode::CpuContention).count()
        };
        let hours = [(); 2].map(|_| slowed(&mut s, 3600));
        assert!((1..=8).contains(&hours[0]) && hours[1] <= 5, "{hours:?}");
    }

    /// RHEL and its relatives: half of what the administrator set, not half of the two workers of the start.
    #[test]
    fn without_waiting_times_half_of_the_workers_that_were_set_run() {
        for (set, most, want) in [(8, 8, 4), (5, 8, 3), (8, 2, 2), (2, 8, 1), (1, 1, 1)] {
            let mut c = Controller::new(set.min(2), None);
            c.allow_growth(Growth { set, most, cpus: 8, worker_bytes: 0 });
            let mut s = full();
            s.io.pressure.host = Reading::Unsupported;
            for t in 0..200 {
                let now = Duration::from_secs(t);
                let _ = c.step(&s, now).or_else(|| c.grow(&s, Work { done: t * 1000, queued: 9 }, now));
                assert_eq!((c.workers(), c.is_fallback()), (want, true), "{set} set, at most {most}, second {t}");
            }
        }
    }

    #[test]
    fn one_more_worker_leaves_the_job_room_in_its_cgroup() {
        let mut s = full();
        (s.memory.own_bytes, s.memory.cgroup_max_bytes) = (Reading::Known(700), Reading::Known(1000));
        assert!(room_for(&s, 1000 * OWN_MEMORY / 100 - 701) && !room_for(&s, 1000 * OWN_MEMORY / 100 - 700));
        s.memory.cgroup_max_bytes = Reading::Unknown;
        assert!(!room_for(&s, 0), "not known is no room");
    }

    #[test]
    fn a_neighbour_during_a_trial_takes_the_new_worker_back() {
        let speed = |n: usize| 1_000_000 * n as u64;
        let mut s = may_grow(8);
        assert_eq!(s.works(35, [0; 3], 9, speed), [(MORE, State::Normal, 3)]);
        s.others = (300, 0);
        assert_eq!(s.works(4, [500, 0, 0], 9, speed), [(ReasonCode::CpuContention, State::Slow, 1)], "half of the others");
        assert_eq!(s.works(31, [0; 3], 9, speed), [(BETTER, State::Normal, 2)], "without the worker on trial");
    }

    #[test]
    fn a_standstill_of_all_pauses_the_job_and_it_comes_back_step_by_step() {
        for (disk, memory, code) in [(0, 50, MEMORY), (300, 0, DISK)] {
            let mut s = Server::new(3, (0, 50));
            // Below the limit for a standstill, for a long time.
            assert!(s.for_all(100, disk.min(299), memory.min(49)).iter().all(|c| c.1 == State::Slow));
            s = Server::new(3, (0, 50));
            assert_eq!(s.for_all(3, disk, memory).last(), Some(&(code, State::Paused, 1)));
            assert_eq!(s.for_all(100, disk, memory), [], "as long as it lasts");
            assert_eq!(s.seconds(30, [0; 3]), []);
            assert_eq!(s.second([0; 3]), Some((BETTER, State::Resuming, 1)));
            // Not calm, but no pressure either: one more worker each 30 seconds.
            assert_eq!(s.seconds(29, [300, 150, 60]), []);
            // The time for reading comes back in quarters.
            assert_eq!(
                s.seconds(61, [300, 150, 60]),
                [(BETTER, State::Resuming, 2), (BETTER, State::Resuming, 3), (BETTER, State::Normal, 3)]
            );
        }
    }

    /// The shares while the disks stay short, each with the second in which it began. `got`: bytes per second from the disk with
    /// a share in percent, and whether the whole work counts.
    fn shares(got: impl Fn(u64, bool) -> u64) -> Vec<(u64, u64, bool)> {
        let mut s = Server::new(4, (0, 50));
        let mut seen = Vec::new();
        for _ in 0..200 {
            let (share, whole) = s.c.read_share();
            s.got = got(share.unwrap_or(100), whole);
            if s.second([0, 200, 0]).is_some() {
                seen.push((s.now, s.c.read_share().0.unwrap(), s.c.read_share().1));
            }
        }
        assert_eq!((s.c.state(), s.c.workers()), (State::Slow, 2), "never a pause, never less than the lowest share");
        seen
    }

    #[test]
    fn while_the_disks_stay_short_the_job_reads_less_step_by_step() {
        const MB: u64 = 1 << 20;
        let steps = [(4, 50, false), (14, 25, false), (24, 10, false), (34, 5, false)];
        // The share works. The files are in memory. So little that it does not matter.
        assert_eq!(shares(|share, _| share * MB), steps);
        assert_eq!(shares(|_, _| 0), steps);
        assert_eq!(shares(|_, _| MB - 1), steps);
    }

    /// The kernel reads ahead while the job computes: the reads take no time, and the disk works all the same.
    #[test]
    fn a_share_of_the_reads_that_changes_nothing_becomes_a_share_of_the_work() {
        const MB: u64 = 1 << 20;
        let works = |share: u64, whole: bool| if whole { share * MB } else { 100 * MB };
        assert_eq!(shares(works), [(4, 50, false), (7, 50, true), (17, 25, true), (27, 10, true), (37, 5, true)]);
        // Not even that helps: down at once, as far as it goes.
        assert_eq!(shares(|_, _| 100 * MB), [(4, 50, false), (7, 50, true), (10, 25, true), (13, 10, true), (16, 5, true)]);
    }

    #[test]
    fn only_short_disks_or_memory_bound_the_reading_and_it_comes_back_step_by_step() {
        // Only the CPUs are short: fewer workers are enough. Then the disks are short too.
        let mut s = Server::new(4, (300, 50));
        s.seconds(100, [500, 0, 0]);
        assert_eq!((s.c.state(), s.c.read_share()), (State::Slow, (None, false)));
        assert_eq!(s.seconds(3, [500, 200, 0]), [(ReasonCode::GroupContended, State::Slow, 2)]);
        assert_eq!(s.c.read_share(), (Some(50), false));
        s.seconds(31, [0; 3]);
        assert_eq!((s.c.state(), s.c.read_share()), (State::Normal, (None, false)));
        // Memory: one step.
        let mut s = Server::new(4, (0, 0));
        s.seconds(100, [0, 0, 100]);
        assert_eq!(s.c.read_share(), (Some(50), false));
        // From the lowest share, and after a pause.
        for (pause, want) in [(false, vec![30, 55, 80, 100]), (true, vec![25, 50, 75, 100])] {
            let mut s = Server::new(1, (0, 50));
            if pause {
                s.for_all(3, 0, 60)
            } else {
                s.seconds(60, [0, 200, 0])
            };
            let mut seen = Vec::new();
            while s.c.state() != State::Normal {
                if s.second([0; 3]).is_some() {
                    seen.push(s.c.read_share().0.unwrap_or(100));
                }
            }
            assert_eq!(seen, want);
        }
    }

    #[test]
    fn a_neighbour_that_returns_slows_the_job_down_and_pauses_it_again() {
        let mut s = Server::new(4, (0, 50));
        s.for_all(3, 400, 0);
        s.for_all(10, 400, 0);
        assert_eq!(s.seconds(31, [0; 3]), [(BETTER, State::Resuming, 1)]);
        assert_eq!(s.for_all(3, 400, 0), [(DISK, State::Paused, 1)]);
        s.for_all(10, 400, 0);
        // Below the level of a pause: slower after three samples, with never more workers than before.
        assert_eq!(s.seconds(31, [0; 3]), [(BETTER, State::Resuming, 1)]);
        assert_eq!(s.seconds(3, [0, 220, 0]), [(ReasonCode::GroupContended, State::Slow, 1)]);
    }

    /// One busy second is chance, also while the job comes back.
    #[test]
    fn single_peaks_do_not_keep_a_job_from_coming_back() {
        let mut s = Server::new(3, (300, 50));
        s.for_all(3, 400, 0);
        s.for_all(10, 400, 0);
        assert_eq!(s.seconds(31, [0; 3]), [(BETTER, State::Resuming, 1)]);
        let mut seen = Vec::new();
        for second in 1..=120 {
            seen.extend(s.second(if second % 10 == 0 { [900, 0, 0] } else { [0; 3] }));
        }
        assert_eq!(seen, [(BETTER, State::Resuming, 2), (BETTER, State::Resuming, 3), (BETTER, State::Normal, 3)]);
        // Two in a row are not enough, three are.
        s.for_all(13, 400, 0);
        s.seconds(31, [0; 3]);
        assert_eq!(s.seconds(2, [900, 0, 0]), []);
        assert_eq!(s.second([900, 0, 0]), Some((ReasonCode::CpuContention, State::Slow, 1)));
    }

    #[test]
    fn a_pause_that_ends_the_pressure_at_once_was_needless_and_the_next_one_waits_longer() {
        let mut s = Server::new(4, (0, 50));
        let mut waits = Vec::new();
        for n in 1..=8 {
            let from = s.now;
            while s.c.state() != State::Paused {
                s.for_all(1, 500, 0);
            }
            waits.push(s.now - from);
            // The disks are quiet as soon as the job stands still.
            assert_eq!(s.second([0, 500, 0]), None);
            assert_eq!(s.second([0; 3]), Some((BETTER, State::Slow, 2)));
            assert_eq!(s.c.needless_pauses(), n);
        }
        assert!(waits[0] == 3 && waits[1..].is_sorted() && waits[1] >= 30, "{waits:?}");
        assert!(waits[7] >= 900 && waits[7] <= 903, "{waits:?}");
        // Memory is another matter.
        assert_eq!(s.for_all(3, 0, 60).last(), Some(&(MEMORY, State::Paused, 1)));
    }

    #[test]
    fn a_job_that_would_mostly_stand_still_gives_up() {
        let given_up = |limit: Option<u64>, before: u32| {
            let mut s = Server::new(2, (0, 50));
            s.c.limit = limit.map(Duration::from_secs);
            s.seconds(before, [0; 3]);
            s.for_all(3, 0, 500);
            let from = s.now;
            while !s.c.gave_up(Duration::from_secs(s.now)) {
                s.for_all(1, 0, 500);
            }
            s.now - from
        };
        assert_eq!(given_up(None, 0), 900, "the longest pause");
        assert_eq!(given_up(Some(600), 0), 301, "half of the time limit");
        assert_eq!(given_up(Some(86_400), 0), 900);
        // Many pauses, each short enough: half of the time so far, looked at after half an hour.
        let mut s = Server::new(2, (0, 50));
        while !s.c.gave_up(Duration::from_secs(s.now)) {
            s.for_all(100, 0, 500);
            if !s.c.gave_up(Duration::from_secs(s.now)) {
                s.seconds(31, [0; 3]);
            }
        }
        assert!(s.now >= 1800 && s.now < 2000, "{}", s.now);
        let mut c = Controller::new(2, None);
        assert!(!c.gave_up(Duration::from_secs(1 << 30)));
        c.step(&Sample::unavailable(), Duration::ZERO);
        assert!(!c.gave_up(Duration::from_secs(1 << 30)), "only a pause can be too long");
    }

    /// RHEL and its relatives.
    #[test]
    fn without_waiting_times_half_of_the_workers_is_the_most() {
        let server = |busy: u32, own: u32, disk: u32, requests: u64| {
            let mut s = full();
            for p in [&mut s.cpu.pressure, &mut s.io.pressure, &mut s.memory.pressure] {
                *p = PressurePair::all(Reading::Unsupported);
            }
            (s.cpu.busy_permille, s.cpu.own_permille) = (Reading::Known(busy), Reading::Known(own));
            let mut io = IoValues::all(&Reading::<()>::Unknown);
            (io.read_bytes_per_s, io.write_bytes_per_s) = (Reading::Known(0), Reading::Known(0));
            (io.requests_per_s, io.utilisation_permille) = (Reading::Known(requests), Reading::Known(disk));
            s.disks = vec![DiskSample { major: 8, minor: 0, class: DeviceClass::Hdd, io }];
            s
        };
        for (workers, half) in [(8, 4), (3, 2), (1, 1)] {
            let mut c = Controller::new(workers, None);
            assert_eq!(c.step(&server(0, 0, 0, 0), Duration::ZERO), Some(ReasonCode::TelemetryUnavailable));
            assert_eq!((c.is_fallback(), c.workers(), c.state()), (true, half, State::Normal));
            assert_eq!(c.read_share(), (Some(50), false), "never without a bound");
            // Busy with the job itself: nothing changes, also in a long quiet time.
            for n in 1..200 {
                assert_eq!(c.step(&server(1000, 1000, 1000, 0), Duration::from_secs(n)), None);
            }
            // Busy with others too: slower, and back to half, never more.
            for (busy, code) in [(server(900, 100, 0, 0), ReasonCode::CpuContention), (server(0, 0, 800, 50), ReasonCode::GroupContended)] {
                let at = |n: u64| Duration::from_secs(1000 + n);
                let mut c = Controller::new(workers, None);
                c.step(&server(0, 0, 0, 0), at(0));
                assert_eq!([1, 2, 3].map(|n| c.step(&busy, at(n))), [None, None, Some(code)]);
                assert_eq!((c.state(), c.workers()), (State::Slow, half.div_ceil(2)));
                assert_eq!((4..40).filter_map(|n| c.step(&server(100, 50, 100, 5), at(n))).count(), 1);
                assert_eq!((c.state(), c.workers(), c.read_share().0), (State::Normal, half, Some(50)));
            }
        }
    }

    #[test]
    fn little_free_memory_slows_down_and_very_little_pauses() {
        const GB: u64 = 1 << 30;
        const MB: u64 = 1 << 20;
        let after = |all: u64, free: u64, own: u64, max: Reading<u64>| {
            let mut s = full();
            for p in [&mut s.cpu.pressure, &mut s.io.pressure, &mut s.memory.pressure] {
                p.host = Reading::Known(Pressure { some: PressureLine::default(), full: Reading::Unsupported });
            }
            (s.memory.total_bytes, s.memory.available_bytes) = (Reading::Known(all), Reading::Known(free));
            (s.memory.own_bytes, s.memory.cgroup_max_bytes) = (Reading::Known(own), max);
            let mut c = Controller::new(4, None);
            for n in 0..10 {
                c.step(&s, Duration::from_secs(n));
            }
            c.state()
        };
        let none = Reading::Unlimited;
        assert_eq!(after(64 * GB, 512 * MB, 0, none), State::Normal);
        assert_eq!(after(64 * GB, 511 * MB, 0, none), State::Slow);
        assert_eq!(after(64 * GB, 255 * MB, 0, none), State::Paused);
        // A small server is not short of memory all the time.
        assert_eq!(after(GB, 150 * MB, 0, none), State::Normal);
        assert_eq!(after(GB, 100 * MB, 0, none), State::Slow);
        // Near the limit of the own cgroup. A limit that is not known is no limit that was reached.
        assert_eq!(after(64 * GB, 9 * GB, 85 * MB, Reading::Known(100 * MB)), State::Slow);
        assert_eq!(after(64 * GB, 9 * GB, 84 * MB, Reading::Known(100 * MB)), State::Normal);
        assert_eq!(after(64 * GB, 9 * GB, 85 * MB, Reading::Error), State::Normal);
    }

    #[test]
    fn a_job_at_the_end_of_its_memory_ends_before_the_kernel_kills_it() {
        let sample = |own: u64, max: Reading<u64>, waits: Option<u32>| {
            let mut s = full();
            (s.memory.own_bytes, s.memory.cgroup_max_bytes) = (Reading::Known(own), max);
            s.memory.pressure.cgroup = waits.map_or(Reading::Unsupported, |avg10| {
                let line = PressureLine { avg10, ..PressureLine::default() };
                Reading::Known(Pressure { some: line, full: Reading::Known(line) })
            });
            s
        };
        let ends_at = |s: &Sample| {
            let mut c = Controller::new(4, None);
            (1..=20).find(|n| {
                let now = Duration::from_secs(*n);
                c.step(s, now);
                c.must_end(now) == Some(StopReason::MemoryAbort)
            })
        };
        let max = Reading::Known(1000);
        assert_eq!(ends_at(&sample(950, max, Some(1))), Some(1));
        assert_eq!(ends_at(&sample(950, max, None)), Some(3));
        assert_eq!(ends_at(&sample(949, max, Some(9000))), None);
        for unknown in [Reading::Unlimited, Reading::Unknown, Reading::Error] {
            assert_eq!(ends_at(&sample(u64::MAX, unknown, Some(9000))), None);
        }
    }

    #[test]
    fn a_job_starts_unless_it_would_pause_at_once() {
        let server = |disk: u32, memory: u32, free: u64| {
            let mut s = full();
            // The moment does not count, and the CPUs never do.
            let line = |avg60| PressureLine { avg10: 10_000, avg60, avg300: 0, total_us: 0 };
            let p = |some, full| Reading::Known(Pressure { some: line(some), full: Reading::Known(line(full)) });
            (s.cpu.pressure.host, s.io.pressure.host, s.memory.pressure.host) = (p(10_000, 10_000), p(10_000, disk), p(10_000, memory));
            (s.memory.total_bytes, s.memory.available_bytes) = (Reading::Known(64 << 30), Reading::Known(free));
            too_loaded(&s)
        };
        assert_eq!(server(2999, 499, 256 << 20), None);
        assert!(server(3000, 0, 1 << 40).is_some_and(|t| t.contains("disks")));
        assert!(server(0, 500, 1 << 40).is_some_and(|t| t.contains("memory is short")));
        assert!(server(0, 0, 255 << 20).is_some_and(|t| t.contains("very little memory")));
        assert_eq!(too_loaded(&Sample::unavailable()), None);
    }

    #[test]
    fn missing_or_restarted_counters_are_no_pressure() {
        let mut c = Controller::new(4, None);
        assert_eq!(c.step(&Sample::unavailable(), Duration::ZERO), Some(ReasonCode::TelemetryUnavailable));
        for n in 1..10 {
            assert_eq!(c.step(&Sample::unavailable(), Duration::from_secs(n)), None);
        }
        // The counter went backwards: the average of the kernel counts.
        let mut s = Server::new(4, (300, 0));
        s.second([1000, 0, 0]);
        s.total = [0; 5];
        assert_eq!((s.second([0; 3]), s.c.high), (None, 0));
    }
}
