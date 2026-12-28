// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Telemetry contract of the governor: the sample model with an explicit state per value, sufficiency, conservative capacity, an always-unavailable source and a scripted fake
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — telemetry interface, fake source and unit tests
// Assisted-by: Claude Code (Anthropic) — explicit-state sample model, sufficiency and conservative capacity
// =============================================================================
//! Telemetry the governor samples (docs/design/contracts/BUDGET.md §8). The kernel source is
//! `governor::kernel`; each source implements [`TelemetrySource`].
//!
//! Every value is a [`Reading`]: `Known(value)`, `Unlimited`, `Unknown`, `Unsupported` or
//! `Error`. Unknown is never unlimited: a limit that cannot be read is named by
//! [`Sample::missing`], makes the sample insufficient, and makes [`memory_capacity`] and
//! [`cpu_capacity`] return the conservative fallback with `TELEMETRY_UNAVAILABLE`. It can
//! never lead to more resource use than a known limit would.

use std::collections::VecDeque;
use std::sync::Mutex;

use serde::Serialize;

use super::preset::Ceilings;
use super::reasons::ReasonCode;
pub use crate::platform::cgroup::Version as CgroupVersion;
pub use crate::platform::diskstats::Latency;
pub use crate::platform::psi::PsiLine as PressureLine;
pub use crate::platform::reading::Reading;
pub use crate::platform::topology::{DeviceClass, NetKind};

/// One pressure file: the `some` line and the `full` line (averages in hundredths of a
/// percent, totals in microseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Pressure {
    pub some: PressureLine,
    /// Host CPU without a `full` line (kernels before 5.13) is `Known` with all zeros, the
    /// value kernels from 6.0 on report for host-level CPU `full`. A cgroup CPU file without
    /// it is `Unsupported`.
    pub full: Reading<PressureLine>,
}

/// Pressure of one resource, host-wide and for the own cgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PressurePair {
    pub host: Reading<Pressure>,
    pub cgroup: Reading<Pressure>,
}

/// Data quality of a sample: when it was taken and over what interval its rates are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Quality {
    /// Monotonic milliseconds since the source was created.
    pub taken_at_ms: u64,
    /// Milliseconds since the previous sample of the same source (`Unknown` on the first).
    pub interval_ms: Reading<u64>,
}

/// CPU: capacity and contention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CpuSample {
    /// CPUs online on the host.
    pub online: Reading<u32>,
    /// CPUs this process may run on (affinity).
    pub affinity: Reading<u32>,
    /// Effective cgroup CPU quota, thousandths of a CPU (smallest over the cgroup chain).
    pub quota_millicpus: Reading<u64>,
    /// CPU time in the interval, of the whole host and of this process, per mille of all CPUs.
    pub busy_permille: Reading<u32>,
    pub own_permille: Reading<u32>,
    pub pressure: PressurePair,
}

/// Memory: host availability and the own cgroup's usage and limits. The hard limit
/// (`memory.max`) and the throttling threshold (`memory.high`) are kept apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MemorySample {
    pub total_bytes: Reading<u64>,
    /// `MemAvailable`; never estimated.
    pub available_bytes: Reading<u64>,
    pub cgroup_current_bytes: Reading<u64>,
    /// Effective hard limit.
    pub cgroup_max_bytes: Reading<u64>,
    /// Effective throttling threshold (`Unsupported` where the memory controller is v1).
    pub cgroup_high_bytes: Reading<u64>,
    /// Smallest `max - current` over the cgroup chain.
    pub cgroup_headroom_bytes: Reading<u64>,
    /// Memory of this process. That of its cgroup also has the page cache, which the kernel can take back.
    pub own_bytes: Reading<u64>,
    pub pressure: PressurePair,
}

/// Swap: availability, usage and activity. There is no separate swap pressure file: swap-in
/// stalls are part of memory pressure; the activity rates show swapping itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SwapSample {
    pub total_bytes: Reading<u64>,
    pub free_bytes: Reading<u64>,
    pub used_bytes: Reading<u64>,
    pub cgroup_current_bytes: Reading<u64>,
    pub cgroup_max_bytes: Reading<u64>,
    /// Pages swapped in and out per second over the interval.
    pub pages_in_per_s: Reading<u64>,
    pub pages_out_per_s: Reading<u64>,
}

/// I/O pressure and this process's own I/O (to separate it from everyone else's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct IoSample {
    pub pressure: PressurePair,
    /// Bytes this process caused to be read from storage (cumulative).
    pub own_read_bytes: Reading<u64>,
    /// Bytes the own cgroup read from storage (cumulative, all devices).
    pub cgroup_read_bytes: Reading<u64>,
    /// Bytes this process read from and wrote to storage in the interval, per second.
    pub own_bytes_per_s: Reading<u64>,
    /// Requests to disks in the interval that can be of this process, per second: those of the own cgroup. `Unsupported`
    /// where the cgroup does not count them, which is usual for a service or a session: nothing else counts them.
    pub own_requests_per_s: Reading<u64>,
}

/// The cgroup layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CgroupSample {
    pub version: Reading<CgroupVersion>,
    /// The hierarchy holding the memory controller (`Unsupported` when none is attached).
    pub memory_hierarchy: Reading<CgroupVersion>,
}

/// Interval values of one physical disk or of a device group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct IoValues {
    /// Requests in flight at the end of the interval.
    pub inflight: Reading<u64>,
    /// Mean latency per completed request; `Known(Idle)` when nothing completed.
    pub latency: Reading<Latency>,
    pub read_bytes_per_s: Reading<u64>,
    pub write_bytes_per_s: Reading<u64>,
    /// Requests completed in the interval, per second.
    pub requests_per_s: Reading<u64>,
    /// Busy fraction, per mille (the busiest member for a group).
    pub utilisation_permille: Reading<u32>,
}

/// One physical disk. Each watched disk appears once, however many groups share it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DiskSample {
    pub major: u32,
    pub minor: u32,
    pub class: DeviceClass,
    pub io: IoValues,
}

/// A device group (a disk or a pool), derived from its member disks. Never add groups
/// together: overlapping pools share disks (BUDGET.md §4.1); totals come from `disks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupSample {
    /// Opaque group key (never a path).
    pub group: String,
    /// Member disks `(major, minor)`.
    pub disks: Vec<(u32, u32)>,
    pub io: IoValues,
}

/// A network filesystem endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointSample {
    /// Opaque endpoint key (never a server name or path).
    pub key: String,
    /// Filesystem family (NFS, SMB, other).
    pub kind: NetKind,
    /// Mean round-trip time per operation in the interval (`Known(Idle)`: no operation).
    pub latency: Reading<Latency>,
    pub operations: Reading<u64>,
    pub retransmissions: Reading<u64>,
    /// Major timeouts in the interval: the endpoint stopped answering.
    pub timeouts: Reading<u64>,
}

/// One sample. Every value carries its state; nothing is a guess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sample {
    pub quality: Quality,
    pub cpu: CpuSample,
    pub memory: MemorySample,
    pub swap: SwapSample,
    pub io: IoSample,
    pub cgroup: CgroupSample,
    pub disks: Vec<DiskSample>,
    pub groups: Vec<GroupSample>,
    pub endpoints: Vec<EndpointSample>,
}

/// The missing state `r` as a reading of another type (`Known` becomes `Error`: callers
/// pass only missing states).
pub fn restate<T, U>(r: &Reading<T>) -> Reading<U> {
    Reading::<U>::worst_missing(r, r).unwrap_or(match r {
        Reading::Unlimited => Reading::Unlimited,
        _ => Reading::Error,
    })
}

impl IoValues {
    /// Every value in the missing state `r` (a source that could not be read).
    pub fn all<T>(r: &Reading<T>) -> Self {
        IoValues {
            inflight: restate(r),
            latency: restate(r),
            read_bytes_per_s: restate(r),
            write_bytes_per_s: restate(r),
            requests_per_s: restate(r),
            utilisation_permille: restate(r),
        }
    }
}

impl PressurePair {
    pub(super) fn all(r: Reading<Pressure>) -> Self {
        PressurePair { host: r, cgroup: r }
    }
}

impl Default for Sample {
    fn default() -> Self {
        Sample::unavailable()
    }
}

/// Number of values [`Sample::required`] checks.
pub const REQUIRED: usize = 12;

impl Sample {
    /// A sample with nothing measured: every value `Unknown`.
    pub fn unavailable() -> Self {
        Sample {
            quality: Quality { taken_at_ms: 0, interval_ms: Reading::Unknown },
            cpu: CpuSample {
                online: Reading::Unknown,
                affinity: Reading::Unknown,
                quota_millicpus: Reading::Unknown,
                busy_permille: Reading::Unknown,
                own_permille: Reading::Unknown,
                pressure: PressurePair::all(Reading::Unknown),
            },
            memory: MemorySample {
                total_bytes: Reading::Unknown,
                available_bytes: Reading::Unknown,
                cgroup_current_bytes: Reading::Unknown,
                cgroup_max_bytes: Reading::Unknown,
                cgroup_high_bytes: Reading::Unknown,
                cgroup_headroom_bytes: Reading::Unknown,
                own_bytes: Reading::Unknown,
                pressure: PressurePair::all(Reading::Unknown),
            },
            swap: SwapSample {
                total_bytes: Reading::Unknown,
                free_bytes: Reading::Unknown,
                used_bytes: Reading::Unknown,
                cgroup_current_bytes: Reading::Unknown,
                cgroup_max_bytes: Reading::Unknown,
                pages_in_per_s: Reading::Unknown,
                pages_out_per_s: Reading::Unknown,
            },
            io: IoSample {
                pressure: PressurePair::all(Reading::Unknown),
                own_read_bytes: Reading::Unknown,
                cgroup_read_bytes: Reading::Unknown,
                own_bytes_per_s: Reading::Unknown,
                own_requests_per_s: Reading::Unknown,
            },
            cgroup: CgroupSample { version: Reading::Unknown, memory_hierarchy: Reading::Unknown },
            disks: Vec::new(),
            groups: Vec::new(),
            endpoints: Vec::new(),
        }
    }

    /// The values the adaptive presets require: `(name, state, usable)`. A value is usable
    /// when it is `Known` or `Unlimited`; `memory_high` is also usable when `Unsupported` on
    /// a v1 memory controller, which has no such threshold.
    pub fn required(&self) -> [(&'static str, &'static str, bool); REQUIRED] {
        fn v<T>(name: &'static str, r: &Reading<T>) -> (&'static str, &'static str, bool) {
            (name, r.state(), !r.is_missing())
        }
        let m = &self.memory;
        let high_v1 = m.cgroup_high_bytes == Reading::Unsupported && self.cgroup.memory_hierarchy == Reading::Known(CgroupVersion::V1);
        let high = v("memory_high", &m.cgroup_high_bytes);
        [
            v("cpu_online", &self.cpu.online),
            v("cpu_affinity", &self.cpu.affinity),
            v("cpu_quota", &self.cpu.quota_millicpus),
            v("cpu_pressure", &self.cpu.pressure.host),
            v("memory_total", &m.total_bytes),
            v("memory_available", &m.available_bytes),
            v("memory_max", &m.cgroup_max_bytes),
            (high.0, high.1, high.2 || high_v1),
            v("memory_headroom", &m.cgroup_headroom_bytes),
            v("memory_pressure", &m.pressure.host),
            v("io_pressure", &self.io.pressure.host),
            v("own_io", &self.io.own_read_bytes),
        ]
    }

    /// Names of the required values this sample lacks.
    pub fn missing(&self) -> Vec<&'static str> {
        self.required().iter().filter(|(_, _, ok)| !ok).map(|(n, _, _)| *n).collect()
    }

    /// The lacking values with their state (`name=state`), for the visible reason.
    pub fn missing_detail(&self) -> Vec<String> {
        self.required().iter().filter(|(_, _, ok)| !ok).map(|(n, s, _)| format!("{n}={s}")).collect()
    }

    /// Whether the adaptive presets have enough to decide (otherwise: fallback).
    pub fn sufficient(&self) -> bool {
        self.missing().is_empty()
    }

    /// Whether the sample is still valid at `now_ms` (same clock as `taken_at_ms`).
    pub fn is_fresh(&self, now_ms: u64, max_age_ms: u64) -> bool {
        now_ms.saturating_sub(self.quality.taken_at_ms) <= max_age_ms
    }
}

/// What the governor may plan with for one resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Capacity {
    /// A measured upper bound.
    Measured { value: u64 },
    /// A required input is missing: plan with the conservative fallback and record `reason`.
    Fallback { reason: ReasonCode },
}

const FALLBACK: Capacity = Capacity::Fallback { reason: ReasonCode::TelemetryUnavailable };

/// Memory a job may plan with before the safety reserve (HLD §5.9b: H_cg, H_host and A,
/// before R): the smallest of `MemAvailable`, the cgroup headroom and the administrator
/// ceiling. A missing cgroup value (`Unknown`, `Unsupported`, `Error`) gives the fallback,
/// never "no cgroup limit"; only the kernel's own `Unlimited` drops a bound.
pub fn memory_capacity(s: &Sample, ceilings: &Ceilings) -> Capacity {
    let needed = ["memory_available", "memory_max", "memory_high", "memory_headroom"];
    if s.required().iter().any(|(n, _, ok)| needed.contains(n) && !ok) {
        return FALLBACK;
    }
    let m = &s.memory;
    let admin = ceilings.memory_mib.map_or(Reading::Unlimited, |mib| Reading::Known(mib.saturating_mul(1 << 20)));
    match m.available_bytes.min_limit(m.cgroup_headroom_bytes).min_limit(admin) {
        Reading::Known(value) => Capacity::Measured { value },
        _ => FALLBACK,
    }
}

/// CPU a job may plan with, in thousandths of a CPU: the smallest of the online CPUs, the
/// affinity and the cgroup quota. A missing input gives the fallback.
pub fn cpu_capacity(s: &Sample) -> Capacity {
    let c = &s.cpu;
    let cpus = |r: Reading<u32>| r.map(|n| u64::from(n) * 1000);
    match cpus(c.online).min_limit(cpus(c.affinity)).min_limit(c.quota_millicpus) {
        Reading::Known(value) => Capacity::Measured { value },
        _ => FALLBACK,
    }
}

/// A source of samples. Implementations read only kernel state and never block on
/// scanned storage.
pub trait TelemetrySource: Send + Sync + std::fmt::Debug {
    fn sample(&self) -> Sample;
}

/// The source used where nothing is sampled (manual mode): always unavailable.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoTelemetry;

impl TelemetrySource for NoTelemetry {
    fn sample(&self) -> Sample {
        Sample::unavailable()
    }
}

/// Scripted samples for tests: returned in order; the last one repeats.
#[derive(Debug, Default)]
pub struct FakeTelemetry {
    queue: Mutex<VecDeque<Sample>>,
    last: Mutex<Sample>,
}

impl FakeTelemetry {
    pub fn new(samples: impl IntoIterator<Item = Sample>) -> Self {
        FakeTelemetry { queue: Mutex::new(samples.into_iter().collect()), last: Mutex::new(Sample::unavailable()) }
    }

    pub fn push(&self, s: Sample) {
        self.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push_back(s);
    }
}

impl TelemetrySource for FakeTelemetry {
    fn sample(&self) -> Sample {
        let next = self.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner).pop_front();
        let mut last = self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(s) = next {
            *last = s;
        }
        last.clone()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A sample with every required value known; no cgroup limit (the kernel says `max`).
    pub(crate) fn full() -> Sample {
        let line = PressureLine { avg10: 150, ..PressureLine::default() };
        let p = Reading::Known(Pressure { some: line, full: Reading::Known(PressureLine::default()) });
        let pair = PressurePair { host: p, cgroup: p };
        let mut s = Sample::unavailable();
        s.cpu = CpuSample {
            online: Reading::Known(8),
            affinity: Reading::Known(4),
            quota_millicpus: Reading::Unlimited,
            busy_permille: Reading::Known(300),
            own_permille: Reading::Known(200),
            pressure: pair,
        };
        s.memory = MemorySample {
            total_bytes: Reading::Known(8 << 30),
            available_bytes: Reading::Known(4 << 30),
            cgroup_current_bytes: Reading::Known(1 << 20),
            cgroup_max_bytes: Reading::Unlimited,
            cgroup_high_bytes: Reading::Unlimited,
            cgroup_headroom_bytes: Reading::Unlimited,
            own_bytes: Reading::Known(50 << 20),
            pressure: pair,
        };
        s.io = IoSample {
            pressure: pair,
            own_read_bytes: Reading::Known(0),
            cgroup_read_bytes: Reading::Known(0),
            own_bytes_per_s: Reading::Known(0),
            own_requests_per_s: Reading::Known(0),
        };
        s.cgroup = CgroupSample { version: Reading::Known(CgroupVersion::V2), memory_hierarchy: Reading::Known(CgroupVersion::V2) };
        s
    }

    const MISSING: [Reading<u64>; 3] = [Reading::Unknown, Reading::Unsupported, Reading::Error];

    #[test]
    fn missing_signals_are_named_and_never_guessed() {
        let u = NoTelemetry.sample();
        assert!(!u.sufficient());
        assert_eq!(u.missing().len(), REQUIRED);
        assert!(full().sufficient(), "a cgroup limit of `max` is the kernel's statement, not a missing value");
        assert!(full().missing_detail().is_empty());
    }

    #[test]
    fn every_required_value_in_every_missing_state_makes_the_sample_insufficient() {
        for st in MISSING {
            let st32: Reading<u32> = restate(&st);
            let p: Reading<Pressure> = restate(&st);
            let with = |f: &dyn Fn(&mut Sample)| {
                let mut s = full();
                f(&mut s);
                s
            };
            let cases: Vec<(&str, Sample)> = vec![
                ("cpu_online", with(&|s| s.cpu.online = st32)),
                ("cpu_affinity", with(&|s| s.cpu.affinity = st32)),
                ("cpu_quota", with(&|s| s.cpu.quota_millicpus = st)),
                ("cpu_pressure", with(&|s| s.cpu.pressure.host = p)),
                ("memory_total", with(&|s| s.memory.total_bytes = st)),
                ("memory_available", with(&|s| s.memory.available_bytes = st)),
                ("memory_max", with(&|s| s.memory.cgroup_max_bytes = st)),
                ("memory_high", with(&|s| s.memory.cgroup_high_bytes = st)),
                ("memory_headroom", with(&|s| s.memory.cgroup_headroom_bytes = st)),
                ("memory_pressure", with(&|s| s.memory.pressure.host = p)),
                ("io_pressure", with(&|s| s.io.pressure.host = p)),
                ("own_io", with(&|s| s.io.own_read_bytes = st)),
            ];
            assert_eq!(cases.len(), REQUIRED, "every required value is covered");
            for (name, s) in cases {
                assert_eq!(s.missing(), vec![name], "{name} {}", st.state());
                assert_eq!(s.missing_detail(), vec![format!("{name}={}", st.state())]);
                assert!(!s.sufficient());
            }
        }
    }

    #[test]
    fn memory_high_may_be_unsupported_only_on_a_v1_memory_controller() {
        let mut s = full();
        s.memory.cgroup_high_bytes = Reading::Unsupported;
        assert_eq!(s.missing(), vec!["memory_high"], "v2: the threshold exists and must be readable");
        s.cgroup.memory_hierarchy = Reading::Known(CgroupVersion::V1);
        assert!(s.sufficient(), "v1 has no such threshold");
        s.memory.cgroup_high_bytes = Reading::Error;
        assert_eq!(s.missing(), vec!["memory_high"], "an error is never excused");
    }

    /// Negative test: an unreadable cgroup limit can never raise
    /// capacity. Each missing state of each cgroup memory value gives the fallback, never a
    /// measured value, and never more than a known limit allows.
    #[test]
    fn unreadable_cgroup_limit_cannot_raise_capacity() {
        let none = Ceilings::default();
        let mut known = full();
        known.memory.cgroup_max_bytes = Reading::Known(1 << 30);
        known.memory.cgroup_headroom_bytes = Reading::Known(600 << 20);
        assert_eq!(memory_capacity(&known, &none), Capacity::Measured { value: 600 << 20 }, "the headroom binds");
        assert_eq!(memory_capacity(&full(), &none), Capacity::Measured { value: 4 << 30 }, "kernel says max: MemAvailable binds");
        for st in MISSING {
            for which in ["max", "high", "headroom"] {
                let mut s = known.clone();
                match which {
                    "max" => s.memory.cgroup_max_bytes = st,
                    "high" => s.memory.cgroup_high_bytes = st,
                    _ => s.memory.cgroup_headroom_bytes = st,
                }
                assert_eq!(memory_capacity(&s, &none), FALLBACK, "{which} {}", st.state());
            }
        }
        let mut q = full();
        q.cpu.quota_millicpus = Reading::Known(1500);
        assert_eq!(cpu_capacity(&q), Capacity::Measured { value: 1500 });
        assert_eq!(cpu_capacity(&full()), Capacity::Measured { value: 4000 }, "affinity binds");
        for st in MISSING {
            q.cpu.quota_millicpus = st;
            assert_eq!(cpu_capacity(&q), FALLBACK, "quota {}", st.state());
        }
        let admin = Ceilings { memory_mib: Some(100), ..Ceilings::default() };
        assert_eq!(memory_capacity(&known, &admin), Capacity::Measured { value: 100 << 20 }, "the administrator ceiling binds");
    }

    #[test]
    fn freshness_uses_the_sample_timestamp() {
        let mut s = full();
        s.quality.taken_at_ms = 1000;
        assert!(s.is_fresh(1500, 500));
        assert!(!s.is_fresh(1501, 500));
        assert!(s.is_fresh(900, 0), "a clock behind the sample is not stale");
    }

    #[test]
    fn fake_replays_in_order_then_repeats_the_last() {
        let a = full();
        let mut b = full();
        b.io.pressure.host = Reading::Error;
        let f = FakeTelemetry::new([a.clone(), b.clone()]);
        assert_eq!(f.sample(), a);
        assert_eq!(f.sample(), b);
        assert_eq!(f.sample(), b);
        f.push(a.clone());
        assert_eq!(f.sample(), a);
        assert_eq!(FakeTelemetry::new([]).sample(), Sample::unavailable());
    }
}
