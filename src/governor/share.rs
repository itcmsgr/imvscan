// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Bounds the part of the time in which a job reads scanned files
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — read share and unit tests
// =============================================================================
//! A share of 50 % means: on average at most half a read is in progress, all workers together. After reading for some time the
//! readers wait for as long. This needs no knowledge of the disk: a slow or busy disk makes the reads longer, so the job reads
//! less by itself, and bytes that are in memory already cost nearly nothing.
//!
//! It is no limit of the disk. The kernel reads ahead while the job computes, so the time in read calls can be close to zero
//! although the disk works for the job. The controller looks at the bytes that really came from the disk. If they do not
//! fall, the share counts the whole work on a file and not only its reads ([`ReadShare::whole`]). Opening files and listing
//! directories is not counted.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// How long a reader sleeps at most before it looks for a stop or another share.
const POLL: Duration = Duration::from_millis(50);
/// Reading time that is saved up before the readers go on. It makes the waits long enough to be exact.
const WINDOW: i64 = 20_000_000;
/// One very long read is not paid back beyond this, so that a disk that hung for minutes does not stop the job for hours.
const MOST_OWED: i64 = 5_000_000_000;

#[derive(Debug, Default)]
struct Level {
    /// Nanoseconds of reading that are free now; below zero they are owed.
    left: i64,
    at: Duration,
    /// Nobody reads until the window is full again.
    resting: bool,
}

#[derive(Debug, Default)]
pub(super) struct ReadShare {
    /// Percent of the time. 0: no bound.
    percent: AtomicU64,
    whole: AtomicBool,
    level: Mutex<Level>,
}

impl ReadShare {
    pub(super) fn set(&self, percent: Option<u64>, whole: bool, now: Duration) {
        let mut l = self.level.lock().unwrap_or_else(PoisonError::into_inner);
        if self.get().is_none() {
            *l = Level { at: now, ..Level::default() };
        }
        self.whole.store(whole && percent.is_some(), Ordering::SeqCst);
        self.percent.store(percent.map_or(0, |p| p.clamp(1, 100)), Ordering::SeqCst);
    }

    pub(super) fn get(&self) -> Option<u64> {
        Some(self.percent.load(Ordering::SeqCst)).filter(|p| *p > 0)
    }

    /// The whole work on a file counts, not only its reads.
    pub(super) fn whole(&self) -> bool {
        self.whole.load(Ordering::SeqCst)
    }

    /// Something that counts took so long and ended now.
    pub(super) fn used(&self, took: Duration, now: Duration) {
        if let Some(percent) = self.get() {
            let mut l = self.level.lock().unwrap_or_else(PoisonError::into_inner);
            l.earn(percent, now);
            let took = i64::try_from(took.as_nanos()).unwrap_or(i64::MAX);
            l.left = l.left.saturating_sub(took).clamp(-MOST_OWED, WINDOW);
            l.resting |= l.left <= 0;
        }
    }

    /// How long to wait until something may be read; None: now.
    fn missing(&self, now: Duration) -> Option<Duration> {
        let percent = self.get()?;
        let mut l = self.level.lock().unwrap_or_else(PoisonError::into_inner);
        l.earn(percent, now);
        l.left = l.left.min(WINDOW);
        l.resting &= l.left < WINDOW;
        l.resting.then(|| Duration::from_nanos(((WINDOW - l.left) as u64).saturating_mul(100) / percent + 1))
    }

    /// Wait until something may be read, or until `stopped` says so.
    pub(super) fn wait(&self, now: impl Fn() -> Duration, stopped: impl Fn() -> bool) {
        while let Some(d) = self.missing(now()) {
            if stopped() {
                return;
            }
            std::thread::sleep(d.min(POLL));
        }
    }

    pub(super) fn is_free(&self, now: Duration) -> bool {
        self.missing(now).is_none()
    }
}

impl Level {
    fn earn(&mut self, percent: u64, now: Duration) {
        let ns = now.saturating_sub(self.at).as_nanos() * u128::from(percent) / 100;
        self.left = self.left.saturating_add(i64::try_from(ns).unwrap_or(i64::MAX));
        self.at = self.at.max(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Part of the time, in percent, in which reads were in progress. Each one takes `read`, then the worker computes for `work`.
    fn part(percent: Option<u64>, read: Duration, work: Duration) -> f64 {
        let s = ReadShare::default();
        s.set(percent, false, Duration::ZERO);
        let (mut now, mut reading) = (Duration::ZERO, Duration::ZERO);
        while now < Duration::from_secs(1000) {
            match s.missing(now) {
                Some(d) => now += d.min(POLL),
                None => {
                    now += read;
                    reading += read;
                    s.used(read, now);
                    now += work;
                }
            }
        }
        reading.as_secs_f64() * 100.0 / now.as_secs_f64()
    }

    #[test]
    fn the_share_holds_for_fast_and_for_slow_disks() {
        let us = Duration::from_micros;
        for percent in [50, 25, 10, 5] {
            // 6 GB/s from memory, a fast disk, a disk that is overloaded.
            for read in [us(10), us(500), us(200_000)] {
                let p = part(Some(percent), read, Duration::ZERO);
                assert!((p - percent as f64).abs() < 1.0, "{p} of {percent}, {read:?}");
            }
        }
        // A job that computes most of the time does not wait at all.
        let (free, bound) = (part(None, us(10), us(500)), part(Some(5), us(10), us(500)));
        assert!((free - bound).abs() < 0.01, "{free} {bound}");
        assert!(part(None, us(10), Duration::ZERO) > 99.0);
    }

    #[test]
    fn unused_time_is_not_saved_and_a_very_long_read_is_not_paid_back_for_ever() {
        let s = ReadShare::default();
        let now = Duration::from_secs(1 << 30);
        s.set(Some(50), false, Duration::ZERO);
        assert!(s.is_free(now));
        s.used(Duration::from_nanos(WINDOW as u64), now);
        assert!(!s.is_free(now), "only the window was saved");
        s.used(Duration::from_secs(3600), now);
        assert!(s.missing(now).is_some_and(|d| d > Duration::from_secs(10) && d < Duration::from_secs(11)));
    }

    #[test]
    fn a_wait_ends_with_a_stop_and_with_the_end_of_the_bound() {
        let s = ReadShare::default();
        s.set(Some(1), true, Duration::ZERO);
        assert!(s.whole());
        s.used(Duration::from_secs(5), Duration::ZERO);
        let looks = Cell::new(0);
        let stop = || {
            looks.set(looks.get() + 1);
            looks.get() == 3
        };
        s.wait(|| Duration::ZERO, stop);
        assert_eq!(looks.get(), 3);
        s.wait(
            || Duration::ZERO,
            || {
                s.set(None, true, Duration::ZERO);
                false
            },
        );
        assert!(!s.whole());
    }
}
