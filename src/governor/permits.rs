// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Worker permits of one job: how many workers of the fixed pool run at a time
// Implements: ADR-072, ADR-015
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — worker permits with unit tests
// =============================================================================
//! Worker permits of one job. The worker pool has a fixed number of threads; a worker holds a
//! permit while it processes one file or one duplicate read, so the number of permits is the
//! number of workers that run. Lowering it takes effect as running workers finish their file:
//! nothing is interrupted and no file is left out, only the speed changes. At least one
//! permit always exists, so a job always makes progress.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// How often a waiting worker looks for a stop request (a signal cannot wake it).
const STOP_POLL: Duration = Duration::from_millis(50);

#[derive(Debug)]
struct State {
    limit: usize,
    in_use: usize,
}

#[derive(Debug)]
pub(super) struct Permits {
    state: Mutex<State>,
    freed: Condvar,
    pool: usize,
}

impl Permits {
    /// Permits for a pool of `pool` workers, all of which may run.
    pub(super) fn new(pool: usize) -> Self {
        let pool = pool.max(1);
        Permits { state: Mutex::new(State { limit: pool, in_use: 0 }), freed: Condvar::new(), pool }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Allow `n` workers to run, within 1 and the pool size. Returns the value in force.
    pub(super) fn set_limit(&self, n: usize) -> usize {
        let n = n.clamp(1, self.pool);
        self.lock().limit = n;
        self.freed.notify_all();
        n
    }

    pub(super) fn limit(&self) -> usize {
        self.lock().limit
    }

    pub(super) fn in_use(&self) -> usize {
        self.lock().in_use
    }

    /// Take a permit if one is free now.
    pub(super) fn try_take(&self) -> Option<WorkerPermit<'_>> {
        let mut s = self.lock();
        (s.in_use < s.limit).then(|| {
            s.in_use += 1;
            WorkerPermit(self)
        })
    }

    /// Wait for a permit; `None` once `stopped` says so.
    pub(super) fn wait(&self, stopped: impl Fn() -> bool) -> Option<WorkerPermit<'_>> {
        let mut s = self.lock();
        while s.in_use >= s.limit {
            if stopped() {
                return None;
            }
            s = self.freed.wait_timeout(s, STOP_POLL).unwrap_or_else(PoisonError::into_inner).0;
        }
        s.in_use += 1;
        Some(WorkerPermit(self))
    }
}

/// The right to process one file. Dropping it (also on unwinding) returns it.
#[derive(Debug)]
pub struct WorkerPermit<'a>(&'a Permits);

impl Drop for WorkerPermit<'_> {
    fn drop(&mut self) {
        self.0.lock().in_use -= 1;
        self.0.freed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn permits_bound_the_running_workers() {
        let p = Permits::new(3);
        let a = p.try_take();
        let b = p.try_take();
        let c = p.try_take();
        assert!(a.is_some() && b.is_some() && c.is_some());
        assert!(p.try_take().is_none());
        assert_eq!(p.set_limit(1), 1);
        drop((a, b));
        assert!(p.try_take().is_none(), "one worker still runs and only one may");
        drop(c);
        assert!(p.try_take().is_some());
        assert_eq!(p.in_use(), 0);
    }

    #[test]
    fn at_least_one_and_at_most_the_pool() {
        let p = Permits::new(2);
        assert_eq!((p.set_limit(0), p.set_limit(99), p.limit()), (1, 2, 2));
        assert_eq!(Permits::new(0).limit(), 1);
    }

    #[test]
    fn a_waiting_worker_gets_a_freed_permit_or_sees_the_stop() {
        let p = Permits::new(1);
        let held = p.try_take();
        assert!(p.wait(|| true).is_none(), "a stop ends the wait without a permit");
        assert_eq!(p.in_use(), 1);
        let waiting = AtomicBool::new(false);
        std::thread::scope(|s| {
            let t = s.spawn(|| {
                p.wait(|| {
                    waiting.store(true, Ordering::SeqCst);
                    false
                })
                .is_some()
            });
            while !waiting.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            drop(held);
            assert!(t.join().unwrap_or(false));
        });
        assert_eq!(p.in_use(), 0);
    }

    #[test]
    fn a_panic_returns_the_permit() {
        let p = Permits::new(1);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _permit = p.try_take();
            panic!("worker failure");
        }));
        assert!(r.is_err());
        assert_eq!(p.in_use(), 0);
    }
}
