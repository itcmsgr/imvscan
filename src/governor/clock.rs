// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Time source of the governor and the job budgets: the monotonic clock, or a fake clock that tests move
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — injectable clock with unit tests
// =============================================================================
//! Time source of the governor and of the job budgets. The job deadline, the stall limit and
//! waiting times read this clock and never the system clock directly, so tests drive them
//! with a [`FakeClock`] and measure nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A monotonic clock, starting at zero when it is made.
#[derive(Debug, Clone)]
pub struct Clock(Source);

#[derive(Debug, Clone)]
enum Source {
    Monotonic(Instant),
    Fake(FakeClock),
}

impl Default for Clock {
    fn default() -> Self {
        Clock(Source::Monotonic(Instant::now()))
    }
}

impl Clock {
    pub fn now(&self) -> Duration {
        match &self.0 {
            Source::Monotonic(start) => start.elapsed(),
            Source::Fake(f) => f.read(),
        }
    }

    /// Wait for `d` (a fake clock advances instead).
    pub fn sleep(&self, d: Duration) {
        match &self.0 {
            Source::Monotonic(_) => std::thread::sleep(d),
            Source::Fake(f) => f.advance(d),
        }
    }
}

/// A clock that moves only when a test moves it, or by a fixed step on every reading: "the
/// deadline passes at the n-th check" is then exact. Clones share the time.
#[derive(Debug, Clone, Default)]
pub struct FakeClock(Arc<FakeTime>);

#[derive(Debug, Default)]
struct FakeTime {
    now_ns: AtomicU64,
    step_ns: AtomicU64,
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl FakeClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clock(&self) -> Clock {
        Clock(Source::Fake(self.clone()))
    }

    pub fn advance(&self, d: Duration) {
        self.0.now_ns.fetch_add(ns(d), Ordering::SeqCst);
    }

    /// Advance by `d` after every reading.
    pub fn step_per_reading(&self, d: Duration) {
        self.0.step_ns.store(ns(d), Ordering::SeqCst);
    }

    fn read(&self) -> Duration {
        Duration::from_nanos(self.0.now_ns.fetch_add(self.0.step_ns.load(Ordering::SeqCst), Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fake_clock_moves_only_when_told() {
        let f = FakeClock::new();
        let c = f.clock();
        assert_eq!((c.now(), c.now()), (Duration::ZERO, Duration::ZERO));
        f.advance(Duration::from_secs(5));
        c.sleep(Duration::from_secs(1));
        assert_eq!(c.now(), Duration::from_secs(6));
        f.step_per_reading(Duration::from_millis(1));
        assert_eq!((c.now(), c.clone().now()), (Duration::from_secs(6), Duration::from_millis(6001)), "clones share the time");
    }

    #[test]
    fn the_real_clock_never_goes_back() {
        let c = Clock::default();
        let (a, b) = (c.now(), c.now());
        assert!(b >= a);
    }
}
