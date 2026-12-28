// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Bounds the bytes per second that this process gets from the disks, by the setting of the administrator
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — read limit and unit tests
// =============================================================================
//! `governor.max_read_mib_per_second`. It counts what the kernel read from the disks for this process (`read_bytes` of
//! `/proc/self/io`), so it includes what the kernel read ahead, and bytes that were in memory already cost nothing. It looks before
//! each block of a file, so the disk can be faster for a moment and the average holds. Where the kernel does not count, the bytes
//! that the program asks for count instead.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::platform::diskstats::read_self_io;

const POLL: Duration = Duration::from_millis(50);
/// What may be read at once after a time without reading: a second of the limit, at least this.
const BURST_MIN: u64 = 1024 * 1024;

#[derive(Debug, Default)]
struct Level {
    /// Bytes that may be read now; below zero after more was read.
    left: i64,
    at: Duration,
    /// Bytes from the disks so far, at the last look.
    seen: Option<u64>,
}

#[derive(Debug)]
pub(super) struct ReadLimit {
    /// Bytes per second.
    rate: u64,
    /// Bytes that this process got from the disks so far.
    disk: fn() -> Option<u64>,
    level: Mutex<Level>,
    waited_ns: AtomicU64,
}

fn from_kernel() -> Option<u64> {
    read_self_io(Path::new("/proc")).map(|io| io.read_bytes).into_known()
}

impl ReadLimit {
    pub(super) fn new(rate: u64, now: Duration) -> Self {
        Self::counted_by(from_kernel, rate, now)
    }

    fn counted_by(disk: fn() -> Option<u64>, rate: u64, now: Duration) -> Self {
        let level = Level { left: 0, at: now, seen: disk() };
        ReadLimit { rate: rate.max(1), disk, level: Mutex::new(level), waited_ns: AtomicU64::new(0) }
    }

    /// The program got so many bytes of a file. Counts only where the kernel does not.
    pub(super) fn asked(&self, bytes: u64) {
        let mut l = self.level.lock().unwrap_or_else(PoisonError::into_inner);
        if l.seen.is_none() {
            l.left = l.left.saturating_sub_unsigned(bytes);
        }
    }

    /// How long to wait until something may be read; None: now.
    fn missing(&self, now: Duration) -> Option<Duration> {
        let mut l = self.level.lock().unwrap_or_else(PoisonError::into_inner);
        if let (Some(before), Some(n)) = (l.seen, (self.disk)()) {
            l.left = l.left.saturating_sub_unsigned(n.saturating_sub(before));
            l.seen = Some(n);
        }
        let new = u128::from(self.rate) * now.saturating_sub(l.at).as_nanos() / 1_000_000_000;
        // Less than a byte: the time is counted at the next look.
        if new > 0 {
            let full = i64::try_from(self.rate.max(BURST_MIN)).unwrap_or(i64::MAX);
            l.left = l.left.saturating_add(i64::try_from(new).unwrap_or(i64::MAX)).min(full);
            l.at = now;
        }
        (l.left < 0).then(|| Duration::from_secs_f64(-(l.left as f64) / self.rate as f64))
    }

    /// Wait until something may be read, or until `stopped` says so.
    pub(super) fn wait(&self, now: impl Fn() -> Duration, stopped: impl Fn() -> bool) {
        let from = now();
        while let Some(d) = self.missing(now()) {
            if stopped() {
                break;
            }
            std::thread::sleep(d.min(POLL));
        }
        self.waited_ns.fetch_add(now().saturating_sub(from).as_nanos() as u64, Ordering::Relaxed);
    }

    pub(super) fn is_free(&self, now: Duration) -> bool {
        self.missing(now).is_none()
    }

    /// How long the workers waited for it, added up.
    pub(super) fn waited(&self) -> Duration {
        Duration::from_nanos(self.waited_ns.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const MB: u64 = 1 << 20;
    const BLOCK: u64 = 64 * 1024;

    thread_local! {
        static DISK: Cell<u64> = const { Cell::new(0) };
    }

    /// Bytes per second that a reader of blocks gets in 100 seconds. `disk`: bytes that the disk moves for a block.
    fn speed(limit: &ReadLimit, disk: impl Fn(u64) -> u64) -> u64 {
        let (mut now, mut blocks) = (Duration::ZERO, 0);
        while now < Duration::from_secs(100) {
            match limit.missing(now) {
                Some(d) => now += d.min(POLL),
                None => {
                    DISK.set(DISK.get() + disk(blocks));
                    limit.asked(BLOCK);
                    blocks += 1;
                    // The disk alone would give 640 MiB per second.
                    now += Duration::from_micros(100);
                }
            }
        }
        blocks * BLOCK / 100
    }

    #[test]
    fn the_bytes_of_the_disk_are_bound_and_those_in_memory_are_not() {
        for rate in [MB, 10 * MB, 100 * MB] {
            let near = |n: u64| n.abs_diff(rate) <= rate / 20;
            let counted = || ReadLimit::counted_by(|| Some(DISK.get()), rate, Duration::ZERO);
            assert!(near(speed(&counted(), |_| BLOCK)));
            // The kernel reads 1 MiB ahead every 16 blocks.
            assert!(near(speed(&counted(), |n| if n % 16 == 0 { MB } else { 0 })));
            assert!(speed(&counted(), |_| 0) > 600 * MB, "everything is in memory");
            // The kernel does not count.
            assert!(near(speed(&ReadLimit::counted_by(|| None, rate, Duration::ZERO), |_| 0)));
        }
    }

    #[test]
    fn unused_time_gives_no_more_than_one_second_or_one_mebibyte() {
        for (rate, most) in [(100, BURST_MIN), (5 * MB, 5 * MB)] {
            let l = ReadLimit::counted_by(|| None, rate, Duration::ZERO);
            let now = Duration::from_secs(1 << 30);
            assert!(l.is_free(now));
            l.asked(most);
            assert!(l.is_free(now));
            l.asked(1);
            assert!(!l.is_free(now));
        }
    }

    #[test]
    fn a_wait_ends_with_a_stop_and_is_counted() {
        let l = ReadLimit::counted_by(|| None, 1, Duration::ZERO);
        l.asked(1 << 30);
        let (looks, time) = (Cell::new(0), Cell::new(Duration::ZERO));
        let now = || {
            time.set(time.get() + Duration::from_millis(1));
            time.get()
        };
        let stop = || {
            looks.set(looks.get() + 1);
            looks.get() == 3
        };
        l.wait(now, stop);
        assert_eq!(looks.get(), 3);
        assert_eq!(l.waited(), Duration::from_millis(4));
    }
}
