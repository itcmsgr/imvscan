// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Kernel telemetry source: builds governor samples from the platform probes, maps storage domains and names the telemetry-unavailable fallback
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — kernel telemetry source, domain mapping and unit tests
// Assisted-by: Claude Code (Anthropic) — explicit value states, per-disk accounting and NFS endpoint statistics
// =============================================================================
//! [`KernelTelemetry`] implements [`TelemetrySource`] from the read-only platform probes
//! (`platform::{psi, cpus, meminfo, cgroup, diskstats, mountstats, topology}`);
//! docs/design/contracts/BUDGET.md §8. It reads state and makes no decision. Every value
//! carries its state ([`Reading`]); [`unavailable_reason`] names the contract's fallback
//! (`TELEMETRY_UNAVAILABLE`) for the controller to record.
//!
//! Sources:
//! - CPU: `/sys/devices/system/cpu/online`, `Cpus_allowed_list` in `/proc/self/status`,
//!   the effective cgroup quota, host and cgroup `cpu` pressure. A host CPU file without a
//!   `full` line (kernels before 5.13) gives `full` = 0, the value kernels from 6.0 on report
//!   for host-level CPU `full`; memory and I/O files without `full` are malformed (`Error`).
//! - Memory and swap: `/proc/meminfo` (`MemAvailable` is never estimated), `/proc/vmstat`
//!   (`pswpin`, `pswpout`), the cgroup's `memory.{current,max,high}`, headroom and
//!   `memory.swap.{current,max}`, host and cgroup `memory` pressure.
//! - I/O: host and cgroup `io` pressure, `/proc/self/io` `read_bytes`, cgroup `io.stat`.
//! - Disks: `/proc/diskstats` for every watched physical disk, once each; device groups are
//!   derived from their member disks (BUDGET.md §4.1). Interval values need two samples:
//!   the first sample's latency, throughput and utilisation are `Unknown`; counters going
//!   backwards give `Error`; an interval without completed requests gives `Known(Idle)`.
//! - Network endpoints: NFS from `/proc/self/mountstats` (operations, retransmissions, major
//!   timeouts, mean round-trip time); SMB and other network filesystems have no
//!   per-operation statistics here and are `Unsupported`.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use super::reasons::{Domain, ReasonCode};
use super::telemetry::{
    CgroupSample, CpuSample, DiskSample, EndpointSample, GroupSample, IoSample, IoValues, MemorySample, NetKind, Pressure, PressureLine,
    PressurePair, Quality, Reading, Sample, SwapSample, TelemetrySource, restate,
};
use crate::platform::cgroup::Cgroup;
use crate::platform::cpus::{self, HostTicks};
use crate::platform::diskstats::{self, DeviceDelta, DiskCounters, SelfIo};
use crate::platform::meminfo::{self, SwapCounters};
use crate::platform::mountstats::{self, OpTotals};
use crate::platform::psi::{self, Psi, Resource};
use crate::platform::topology::{self, Disk, StorageDomain};

/// Device-group key for storage whose topology could not be resolved (HLD §5.9a item 9:
/// all such roots share one conservative group).
pub const UNKNOWN_DEVICE_GROUP: &str = "shared-unknown";
/// Most device groups, and most network endpoints, one source watches.
pub const MAX_WATCHED_GROUPS: usize = 64;

/// The governor domain of a storage domain. Unknown storage is never guessed into its own
/// group: it shares [`UNKNOWN_DEVICE_GROUP`].
pub fn domain(sd: &StorageDomain) -> Domain {
    match sd {
        StorageDomain::Device { key, .. } => Domain::DeviceGroup(key.clone()),
        StorageDomain::Network { key, .. } => Domain::NetworkEndpoint(key.clone()),
        StorageDomain::Unknown { .. } => Domain::DeviceGroup(UNKNOWN_DEVICE_GROUP.to_string()),
    }
}

/// `TELEMETRY_UNAVAILABLE` when the sample lacks a value the adaptive presets need
/// (`Sample::missing`); the governor then uses its conservative fallback.
pub fn unavailable_reason(s: &Sample) -> Option<ReasonCode> {
    (!s.sufficient()).then_some(ReasonCode::TelemetryUnavailable)
}

#[derive(Debug, Clone)]
struct Group {
    key: String,
    members: Vec<(u32, u32)>,
}

#[derive(Debug)]
struct Previous {
    at: Instant,
    /// Counters of the watched disks.
    disks: Vec<DiskCounters>,
    swap: Reading<SwapCounters>,
    host_cpu: Reading<HostTicks>,
    own_cpu: Reading<u64>,
    own_io: Reading<SelfIo>,
    cgroup_requests: Reading<u64>,
    /// NFS totals per watched endpoint key.
    nfs: Vec<(String, OpTotals)>,
}

/// Telemetry from the running kernel. Cheap to sample: a handful of small files, each read
/// with a byte cap; nothing on scanned storage is touched and nothing is sent to a server.
#[derive(Debug)]
pub struct KernelTelemetry {
    proc_root: PathBuf,
    sys_root: PathBuf,
    cgroup_root: PathBuf,
    /// Watched physical disks, each once (shared by overlapping groups).
    disks: Vec<Disk>,
    groups: Vec<Group>,
    endpoints: Vec<(String, NetKind)>,
    started: Instant,
    /// The previous counters; one lock, taken once per sample after all files are read,
    /// never nested.
    prev: Mutex<Option<Previous>>,
}

impl Default for KernelTelemetry {
    fn default() -> Self {
        Self::with_roots(PathBuf::from("/proc"), PathBuf::from("/sys"), PathBuf::from("/sys/fs/cgroup"))
    }
}

fn host_pressure(r: Resource, p: Reading<Psi>) -> Reading<Pressure> {
    p.and_then(|p| match (p.full, r) {
        (Some(f), _) => Reading::Known(Pressure { some: p.some, full: Reading::Known(f) }),
        (None, Resource::Cpu) => Reading::Known(Pressure { some: p.some, full: Reading::Known(PressureLine::default()) }),
        (None, Resource::Memory | Resource::Io) => Reading::Error,
    })
}

fn cgroup_pressure(r: Resource, p: Reading<Psi>) -> Reading<Pressure> {
    p.and_then(|p| match (p.full, r) {
        (Some(f), _) => Reading::Known(Pressure { some: p.some, full: Reading::Known(f) }),
        (None, Resource::Cpu) => Reading::Known(Pressure { some: p.some, full: Reading::Unsupported }),
        (None, Resource::Memory | Resource::Io) => Reading::Error,
    })
}

/// Per-second rate of `n` units over `ms`.
fn per_s(n: u64, ms: u64) -> u64 {
    (u128::from(n) * 1000 / u128::from(ms.max(1))).min(u128::from(u64::MAX)) as u64
}

fn io_values(inflight: Reading<u64>, delta: &Reading<DeviceDelta>) -> IoValues {
    IoValues {
        inflight,
        latency: delta.map(|d| d.latency),
        read_bytes_per_s: delta.map(|d| per_s(d.read_bytes, d.interval_ms)),
        write_bytes_per_s: delta.map(|d| per_s(d.write_bytes, d.interval_ms)),
        requests_per_s: delta.map(|d| per_s(d.completed, d.interval_ms)),
        utilisation_permille: delta.map(|d| d.utilisation_permille),
    }
}

impl KernelTelemetry {
    /// Probes under other roots (tests and fixtures): `proc_root` for `/proc`, `sys_root`
    /// for `/sys`, `cgroup_root` for `/sys/fs/cgroup`.
    pub fn with_roots(proc_root: PathBuf, sys_root: PathBuf, cgroup_root: PathBuf) -> Self {
        KernelTelemetry {
            proc_root,
            sys_root,
            cgroup_root,
            disks: Vec::new(),
            groups: Vec::new(),
            endpoints: Vec::new(),
            started: Instant::now(),
            prev: Mutex::new(None),
        }
    }

    /// Report counters for `sd`: a device group (its member disks are watched once each,
    /// even when groups overlap) or a network endpoint. Unknown storage has no counters.
    /// Repeated keys, and groups or endpoints beyond [`MAX_WATCHED_GROUPS`], are ignored.
    pub fn watch(mut self, sd: &StorageDomain) -> Self {
        match sd {
            StorageDomain::Device { key, disks, .. } => {
                if self.groups.len() < MAX_WATCHED_GROUPS && !self.groups.iter().any(|g| &g.key == key) {
                    self.groups.push(Group { key: key.clone(), members: disks.iter().map(|d| (d.major, d.minor)).collect() });
                    for d in disks {
                        if !self.disks.iter().any(|w| (w.major, w.minor) == (d.major, d.minor)) {
                            self.disks.push(*d);
                        }
                    }
                }
            }
            StorageDomain::Network { key, kind } => {
                if self.endpoints.len() < MAX_WATCHED_GROUPS && !self.endpoints.iter().any(|(k, _)| k == key) {
                    self.endpoints.push((key.clone(), *kind));
                }
            }
            StorageDomain::Unknown { .. } => {}
        }
        self
    }

    /// NFS totals of one endpoint key in this snapshot: the sum over its mounts, each mount
    /// source once (bind mounts of one export repeat its counters).
    fn nfs_totals(ms: &Reading<Vec<mountstats::MountStats>>, key: &str) -> Reading<OpTotals> {
        ms.as_ref().and_then(|all| {
            let mut seen: Vec<&str> = Vec::new();
            let mut total: Option<OpTotals> = None;
            for m in all.iter().filter(|m| topology::network_endpoint(&m.fstype, &m.source).is_some_and(|(k, _)| k == key)) {
                let Some(t) = &m.totals else { continue };
                if seen.contains(&m.source.as_str()) {
                    continue;
                }
                seen.push(m.source.as_str());
                total = match total {
                    None => Some(*t),
                    Some(acc) => match acc.add(t) {
                        Some(x) => Some(x),
                        None => return Reading::Error,
                    },
                };
            }
            total.map_or(Reading::Unknown, Reading::Known)
        })
    }
}

impl TelemetrySource for KernelTelemetry {
    fn sample(&self) -> Sample {
        let (proc_root, now) = (&self.proc_root, Instant::now());
        // Read every file first; the lock is taken only to compute the intervals.
        let host = |r| host_pressure(r, psi::read_host(proc_root, r));
        let cg = Cgroup::locate(proc_root, &self.cgroup_root);
        let cgv = |f: fn(&Cgroup) -> Reading<u64>| cg.as_ref().and_then(f);
        let cgp = |r| cg.as_ref().and_then(|c| cgroup_pressure(r, c.pressure(r)));
        let mem = meminfo::read(proc_root);
        let vm = meminfo::read_vmstat(proc_root);
        let ds = if self.disks.is_empty() { Reading::Unsupported } else { diskstats::read(proc_root) };
        let ms = if self.endpoints.iter().any(|(_, k)| *k == NetKind::Nfs) { mountstats::read(proc_root) } else { Reading::Unsupported };
        let cur_disks: Vec<Reading<DiskCounters>> = self
            .disks
            .iter()
            .map(|d| {
                ds.as_ref().and_then(|all| {
                    all.iter().find(|c| (c.major, c.minor) == (d.major, d.minor)).cloned().map_or(Reading::Unknown, Reading::Known)
                })
            })
            .collect();
        let cur_nfs: Vec<Reading<OpTotals>> = self
            .endpoints
            .iter()
            .map(|(key, kind)| if *kind == NetKind::Nfs { Self::nfs_totals(&ms, key) } else { Reading::Unsupported })
            .collect();
        let cgroup_io = cg.as_ref().and_then(|c| c.io_stat());
        let cgroup_read_bytes = cgroup_io.as_ref().and_then(|v| Reading::parsed(v.iter().try_fold(0u64, |s, e| s.checked_add(e.rbytes))));
        let cgroup_requests =
            cgroup_io.as_ref().and_then(|v| Reading::parsed(v.iter().try_fold(0u64, |s, e| s.checked_add(e.rios)?.checked_add(e.wios))));
        let host_cpu = cpus::read_host_ticks(proc_root);
        let own_cpu = Reading::parsed(crate::platform::cpu_ticks(proc_root));
        let own_io = diskstats::read_self_io(proc_root);

        let mut prev = self.prev.lock().unwrap_or_else(PoisonError::into_inner);
        let interval_ms = match prev.as_ref().map(|p| now.duration_since(p.at).as_millis()) {
            Some(ms) if ms > 0 => Reading::Known(u64::try_from(ms).unwrap_or(u64::MAX)),
            _ => Reading::Unknown,
        };

        // Physical disks, each once.
        let deltas: Vec<Reading<DeviceDelta>> = cur_disks
            .iter()
            .map(|cur| {
                cur.as_ref().and_then(|c| {
                    let Reading::Known(ms) = interval_ms else { return Reading::Unknown };
                    let Some(p) = prev.as_ref().and_then(|p| p.disks.iter().find(|d| (d.major, d.minor) == (c.major, c.minor))) else {
                        return Reading::Unknown;
                    };
                    Reading::parsed(c.delta(p, ms))
                })
            })
            .collect();
        let inflight: Vec<Reading<u64>> = cur_disks.iter().map(|c| c.as_ref().map(|c| c.in_flight)).collect();
        let disks: Vec<DiskSample> = self
            .disks
            .iter()
            .enumerate()
            .map(|(i, d)| DiskSample { major: d.major, minor: d.minor, class: d.class, io: io_values(inflight[i], &deltas[i]) })
            .collect();
        // Device groups, derived from their member disks.
        let groups = self
            .groups
            .iter()
            .map(|g| {
                let idx: Vec<usize> = g.members.iter().filter_map(|m| self.disks.iter().position(|d| (d.major, d.minor) == *m)).collect();
                if idx.is_empty() {
                    return GroupSample { group: g.key.clone(), disks: g.members.clone(), io: IoValues::all(&Reading::<()>::Unknown) };
                }
                let infl = idx.iter().fold(Reading::Known(0u64), |acc, i| acc.zip_with(inflight[*i], u64::saturating_add));
                let merged = idx
                    .iter()
                    .try_fold(Vec::new(), |mut v, i| match deltas[*i] {
                        Reading::Known(d) => {
                            v.push(d);
                            Ok(v)
                        }
                        ref other => Err(restate::<DeviceDelta, DeviceDelta>(other)),
                    })
                    .map_or_else(|m| m, |v| Reading::parsed(DeviceDelta::merge(&v)));
                GroupSample { group: g.key.clone(), disks: g.members.clone(), io: io_values(infl, &merged) }
            })
            .collect();
        // Network endpoints.
        let endpoints = self
            .endpoints
            .iter()
            .zip(&cur_nfs)
            .map(|((key, kind), cur)| {
                let d = cur.as_ref().and_then(|c| {
                    if !interval_ms.is_known() {
                        return Reading::Unknown;
                    }
                    let Some((_, p)) = prev.as_ref().and_then(|p| p.nfs.iter().find(|(k, _)| k == key)) else {
                        return Reading::Unknown;
                    };
                    Reading::parsed(c.delta(p))
                });
                EndpointSample {
                    key: key.clone(),
                    kind: *kind,
                    latency: d.map(|d| d.latency),
                    operations: d.map(|d| d.ops),
                    retransmissions: d.map(|d| d.retransmissions),
                    timeouts: d.map(|d| d.major_timeouts),
                }
            })
            .collect();
        // Swap activity.
        let swap_rate = |f: fn(&SwapCounters) -> u64| {
            vm.as_ref().and_then(|c| {
                let (Reading::Known(ms), Some(Reading::Known(p))) = (interval_ms, prev.as_ref().map(|p| p.swap)) else {
                    return Reading::Unknown;
                };
                Reading::parsed(f(c).checked_sub(f(&p))).map(|n| per_s(n, ms))
            })
        };
        let (pages_in_per_s, pages_out_per_s) = (swap_rate(|c| c.pages_in), swap_rate(|c| c.pages_out));
        // Own use and that of the host. The ticks of all CPUs are the measure, so that both have the same clock.
        let before = prev.as_ref();
        let ticks = host_cpu.zip_with(before.map_or(Reading::Unknown, |p| p.host_cpu), |a, b| {
            Some((a.busy.checked_sub(b.busy)?, a.total.checked_sub(b.total).filter(|t| *t > 0)?))
        });
        let ticks = ticks.and_then(Reading::parsed);
        let permille = |n: u64, all: u64| (u128::from(n) * 1000 / u128::from(all)).min(1000) as u32;
        let busy_permille = ticks.map(|(busy, all)| permille(busy, all));
        let used = own_cpu.zip_with(before.map_or(Reading::Unknown, |p| p.own_cpu), u64::saturating_sub);
        let own_permille = used.zip_with(ticks, |n, (_, all)| permille(n, all));
        let rate = |now: Reading<u64>, then: Reading<u64>| {
            now.zip_with(then, u64::checked_sub).and_then(Reading::parsed).zip_with(interval_ms, per_s)
        };
        let io_before = before.map_or(Reading::Unknown, |p| p.own_io);
        let moved = |io: SelfIo| io.read_bytes.saturating_add(io.write_bytes);
        let own_bytes_per_s = rate(own_io.map(moved), io_before.map(moved));
        // Nothing else counts them. The calls of the process are no measure: most need no request.
        let own_requests_per_s = if cgroup_requests.is_known() {
            rate(cgroup_requests, before.map_or(Reading::Unknown, |p| p.cgroup_requests))
        } else {
            Reading::Unsupported
        };

        *prev = Some(Previous {
            at: now,
            disks: cur_disks.iter().filter_map(|c| c.known().cloned()).collect(),
            swap: vm,
            host_cpu,
            own_cpu,
            own_io,
            cgroup_requests,
            nfs: self.endpoints.iter().zip(&cur_nfs).filter_map(|((k, _), c)| c.known().map(|t| (k.clone(), *t))).collect(),
        });
        drop(prev);

        Sample {
            quality: Quality { taken_at_ms: u64::try_from(now.duration_since(self.started).as_millis()).unwrap_or(u64::MAX), interval_ms },
            cpu: CpuSample {
                online: cpus::read_online(&self.sys_root),
                affinity: cpus::read_affinity(proc_root),
                quota_millicpus: cgv(Cgroup::cpu_quota_millicpus),
                busy_permille,
                own_permille,
                pressure: PressurePair { host: host(Resource::Cpu), cgroup: cgp(Resource::Cpu) },
            },
            memory: MemorySample {
                total_bytes: mem.total_bytes,
                available_bytes: mem.available_bytes,
                cgroup_current_bytes: cgv(Cgroup::memory_current),
                cgroup_max_bytes: cgv(Cgroup::memory_max),
                cgroup_high_bytes: cgv(Cgroup::memory_high),
                cgroup_headroom_bytes: cgv(Cgroup::memory_headroom),
                own_bytes: Reading::parsed(crate::platform::rss_of(proc_root)),
                pressure: PressurePair { host: host(Resource::Memory), cgroup: cgp(Resource::Memory) },
            },
            swap: SwapSample {
                total_bytes: mem.swap_total_bytes,
                free_bytes: mem.swap_free_bytes,
                used_bytes: mem.swap_total_bytes.zip_with(mem.swap_free_bytes, u64::saturating_sub),
                cgroup_current_bytes: cgv(Cgroup::swap_current),
                cgroup_max_bytes: cgv(Cgroup::swap_max),
                pages_in_per_s,
                pages_out_per_s,
            },
            io: IoSample {
                pressure: PressurePair { host: host(Resource::Io), cgroup: cgp(Resource::Io) },
                own_read_bytes: own_io.map(|io| io.read_bytes),
                cgroup_read_bytes,
                own_bytes_per_s,
                own_requests_per_s,
            },
            cgroup: CgroupSample {
                version: cg.as_ref().map(|c| c.version()),
                memory_hierarchy: cg.as_ref().and_then(|c| c.memory_hierarchy()),
            },
            disks,
            groups,
            endpoints,
        }
    }
}

/// The storage domain of a scan root on this host (`/proc/self/mountinfo` and `/sys`);
/// `dev` is the root's `(major, minor)` from the caller's own stat, if it has one.
pub fn storage_domain(root: &std::path::Path, dev: Option<(u32, u32)>) -> StorageDomain {
    match topology::read_mounts(std::path::Path::new("/proc")) {
        Some(m) => topology::domain_for(&m, root, dev, std::path::Path::new("/sys")),
        None => StorageDomain::Unknown { why: "mount table unavailable" },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::psi::PsiLine;
    use crate::platform::topology::DeviceClass;

    #[test]
    fn domains_map_and_unknown_is_shared() {
        let d = StorageDomain::Device { key: "blk-8-0".into(), class: DeviceClass::Hdd, disks: vec![] };
        assert_eq!(domain(&d), Domain::DeviceGroup("blk-8-0".into()));
        let n = StorageDomain::Network { key: "net-0011223344556677".into(), kind: NetKind::Nfs };
        assert_eq!(domain(&n), Domain::NetworkEndpoint("net-0011223344556677".into()));
        assert_eq!(domain(&StorageDomain::Unknown { why: "x" }), Domain::DeviceGroup(UNKNOWN_DEVICE_GROUP.into()));
    }

    #[test]
    fn missing_signals_name_the_fallback_reason() {
        assert_eq!(unavailable_reason(&Sample::unavailable()), Some(ReasonCode::TelemetryUnavailable));
        let full = crate::governor::telemetry::tests::full();
        assert_eq!(unavailable_reason(&full), None);
        let mut s = full.clone();
        s.memory.cgroup_headroom_bytes = Reading::Error;
        assert_eq!(unavailable_reason(&s), Some(ReasonCode::TelemetryUnavailable), "an unreadable cgroup limit is a missing signal");
    }

    #[test]
    fn host_cpu_without_full_is_zero_cgroup_cpu_is_unsupported_others_are_errors() {
        let p = Psi { some: PsiLine { avg10: 120, ..PsiLine::default() }, full: None };
        let zero = Reading::Known(Pressure { some: p.some, full: Reading::Known(PsiLine::default()) });
        assert_eq!(host_pressure(Resource::Cpu, Reading::Known(p)), zero);
        assert_eq!(host_pressure(Resource::Memory, Reading::Known(p)), Reading::Error);
        assert_eq!(host_pressure(Resource::Io, Reading::Known(p)), Reading::Error);
        assert_eq!(cgroup_pressure(Resource::Cpu, Reading::Known(p)).map(|x| x.full), Reading::Known(Reading::Unsupported));
        assert_eq!(cgroup_pressure(Resource::Io, Reading::Known(p)), Reading::Error);
        for st in [Reading::Unsupported, Reading::Error, Reading::Unknown] {
            assert_eq!(host_pressure(Resource::Cpu, st), restate(&st), "state kept");
        }
    }

    #[test]
    fn watch_dedupes_disks_groups_endpoints_and_caps_them() {
        let disk = Disk { major: 8, minor: 0, class: DeviceClass::Ssd };
        let none = PathBuf::from("/nonexistent");
        let mut k = KernelTelemetry::with_roots(none.clone(), none.clone(), none)
            .watch(&StorageDomain::Unknown { why: "x" })
            .watch(&StorageDomain::Network { key: "net-x".into(), kind: NetKind::Smb })
            .watch(&StorageDomain::Network { key: "net-x".into(), kind: NetKind::Smb });
        for i in 0..(MAX_WATCHED_GROUPS + 5) {
            k = k.watch(&StorageDomain::Device { key: format!("pool-{i}"), class: DeviceClass::Ssd, disks: vec![disk] });
        }
        assert_eq!(k.groups.len(), MAX_WATCHED_GROUPS);
        assert_eq!(k.disks.len(), 1, "a disk shared by every group is watched once");
        assert_eq!(k.endpoints.len(), 1);
        let s = k.sample();
        assert_eq!((s.disks.len(), s.groups.len(), s.endpoints.len()), (1, MAX_WATCHED_GROUPS, 1));
        assert_eq!(s.disks[0].io.inflight, Reading::Unsupported, "no diskstats file: unsupported, never guessed");
        assert_eq!(s.endpoints[0].latency, Reading::Unsupported, "SMB: no per-operation statistics");
        assert_eq!(s.quality.interval_ms, Reading::Unknown, "first sample");
        assert_eq!(unavailable_reason(&s), Some(ReasonCode::TelemetryUnavailable));
    }
}
