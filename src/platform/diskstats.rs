// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Block I/O probe: bounded parse of /proc/diskstats and /proc/self/io, with an interval delta helper for in-flight, latency and utilisation
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — diskstats and self-io parsers, delta helper and fixture tests
// =============================================================================
//! Block I/O counters.
//!
//! - `/proc/diskstats`: one line per block device, `major minor name` followed by at least
//!   11 counters (Linux 4.18 adds 4 discard counters, 5.5 adds 2 flush counters; extra
//!   counters are ignored). Any malformed line makes the whole file unavailable; the file
//!   is capped at [`DISKSTATS_CAP`] bytes and [`MAX_DEVICES`] lines.
//! - `/proc/self/io`: this process's storage-layer `read_bytes` / `write_bytes` (page-cache
//!   hits are not counted) and `rchar`. Absent without `CONFIG_TASK_IO_ACCOUNTING`.
//!
//! [`DiskCounters::delta`] turns two snapshots into one interval: in-flight requests,
//! mean latency per completed request and the busy fraction (utilisation). A counter that
//! went backwards (device replaced, counter wrap) gives no delta rather than a wrong one.
//! An interval in which nothing completed has the latency [`Latency::Idle`], which is a
//! measured state, distinct from a latency that could not be measured.

use std::path::Path;

use serde::Serialize;

use super::psi::digits;
use super::reading::Reading;
use super::{PROC_SMALL_CAP, read_bounded};

/// Byte cap for `/proc/diskstats` (about 100 bytes per device).
pub const DISKSTATS_CAP: usize = 1024 * 1024;
/// Most devices accepted from one `/proc/diskstats`.
pub const MAX_DEVICES: usize = 4096;
/// Longest kernel device name accepted.
const MAX_NAME: usize = 64;
/// The kernel's sector unit in `/proc/diskstats`, independent of the device's sector size.
const SECTOR: u64 = 512;

/// One device's cumulative counters (field numbers as in the kernel's `iostats.rst`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskCounters {
    pub major: u32,
    pub minor: u32,
    /// Kernel device name (`sda`, `nvme0n1p2`, `dm-0`).
    pub name: String,
    /// 1: reads completed.
    pub reads: u64,
    /// 3: sectors read (512 bytes).
    pub sectors_read: u64,
    /// 4: milliseconds spent reading.
    pub read_ms: u64,
    /// 5: writes completed.
    pub writes: u64,
    /// 7: sectors written.
    pub sectors_written: u64,
    /// 8: milliseconds spent writing.
    pub write_ms: u64,
    /// 9: requests in flight now (not cumulative).
    pub in_flight: u64,
    /// 10: milliseconds the device had I/O in flight.
    pub io_ticks_ms: u64,
    /// 11: weighted milliseconds doing I/O.
    pub weighted_ms: u64,
}

/// Mean latency of the requests completed in one interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "us", rename_all = "snake_case")]
pub enum Latency {
    /// No request completed in the interval (the device was idle). A measurement, not a
    /// missing value.
    Idle,
    /// Mean time per completed request, microseconds.
    MeanUs(u64),
}

/// One interval of one device (or a sum of devices).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceDelta {
    pub interval_ms: u64,
    /// Requests in flight at the end of the interval.
    pub in_flight: u64,
    /// Requests completed in the interval.
    pub completed: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    /// Time spent on the completed requests (read + write milliseconds).
    pub busy_ms: u64,
    /// Mean time per completed request; [`Latency::Idle`] when nothing completed.
    pub latency: Latency,
    /// Busy fraction of the interval, per mille (0..=1000).
    pub utilisation_permille: u32,
}

impl DiskCounters {
    /// The interval from `prev` to `self`, `interval_ms` long. `None` if the snapshots are
    /// of different devices, the interval is empty, or any counter went backwards.
    pub fn delta(&self, prev: &DiskCounters, interval_ms: u64) -> Option<DeviceDelta> {
        if (self.major, self.minor) != (prev.major, prev.minor) || interval_ms == 0 {
            return None;
        }
        let d = |a: u64, b: u64| a.checked_sub(b);
        let reads = d(self.reads, prev.reads)?;
        let writes = d(self.writes, prev.writes)?;
        let busy_ms = d(self.read_ms, prev.read_ms)?.checked_add(d(self.write_ms, prev.write_ms)?)?;
        let sr = d(self.sectors_read, prev.sectors_read)?;
        let sw = d(self.sectors_written, prev.sectors_written)?;
        let ticks = d(self.io_ticks_ms, prev.io_ticks_ms)?;
        let completed = reads.checked_add(writes)?;
        let util = (u128::from(ticks) * 1000 / u128::from(interval_ms)).min(1000) as u32;
        Some(DeviceDelta {
            interval_ms,
            in_flight: self.in_flight,
            completed,
            read_bytes: sr.saturating_mul(SECTOR),
            write_bytes: sw.saturating_mul(SECTOR),
            busy_ms,
            latency: latency(busy_ms, completed),
            utilisation_permille: util,
        })
    }
}

impl DeviceDelta {
    /// One interval of a storage pool from its members' intervals (same interval): in-flight,
    /// completions, bytes and busy time add up; latency is the mean over all completions;
    /// utilisation is that of the busiest member. `None` without members, with members of
    /// different intervals, or on overflow.
    pub fn merge(members: &[DeviceDelta]) -> Option<DeviceDelta> {
        let (first, rest) = members.split_first()?;
        let mut m = *first;
        for x in rest {
            if x.interval_ms != m.interval_ms {
                return None;
            }
            m.in_flight = m.in_flight.checked_add(x.in_flight)?;
            m.completed = m.completed.checked_add(x.completed)?;
            m.read_bytes = m.read_bytes.checked_add(x.read_bytes)?;
            m.write_bytes = m.write_bytes.checked_add(x.write_bytes)?;
            m.busy_ms = m.busy_ms.checked_add(x.busy_ms)?;
            m.utilisation_permille = m.utilisation_permille.max(x.utilisation_permille);
        }
        m.latency = latency(m.busy_ms, m.completed);
        Some(m)
    }
}

fn latency(busy_ms: u64, completed: u64) -> Latency {
    if completed == 0 {
        return Latency::Idle;
    }
    Latency::MeanUs((u128::from(busy_ms) * 1000 / u128::from(completed)).min(u128::from(u64::MAX)) as u64)
}

/// `/proc/diskstats` under `proc_root`.
pub fn read(proc_root: &Path) -> Reading<Vec<DiskCounters>> {
    match read_bounded(&proc_root.join("diskstats"), DISKSTATS_CAP) {
        Ok(s) => Reading::parsed(parse(&s)),
        Err(e) => Reading::from_io_error(&e),
    }
}

pub fn parse(s: &str) -> Option<Vec<DiskCounters>> {
    let mut out = Vec::new();
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        if out.len() == MAX_DEVICES {
            return None;
        }
        out.push(parse_line(line)?);
    }
    Some(out)
}

fn parse_line(line: &str) -> Option<DiskCounters> {
    let mut t = line.split_ascii_whitespace();
    let major = u32::try_from(digits(t.next()?)?).ok()?;
    let minor = u32::try_from(digits(t.next()?)?).ok()?;
    let name = t.next()?;
    if name.len() > MAX_NAME || !name.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let mut c = [0u64; 11];
    for slot in c.iter_mut() {
        *slot = digits(t.next()?)?;
    }
    // Later kernels append discard and flush counters; they must still be numbers.
    for extra in t {
        digits(extra)?;
    }
    Some(DiskCounters {
        major,
        minor,
        name: name.to_string(),
        reads: c[0],
        sectors_read: c[2],
        read_ms: c[3],
        writes: c[4],
        sectors_written: c[6],
        write_ms: c[7],
        in_flight: c[8],
        io_ticks_ms: c[9],
        weighted_ms: c[10],
    })
}

/// This process's I/O accounting (`/proc/self/io`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelfIo {
    /// Bytes passed to read-type syscalls (including page-cache hits).
    pub rchar: u64,
    /// Bytes this process caused to be fetched from storage.
    pub read_bytes: u64,
    /// Bytes this process caused to be sent to storage.
    pub write_bytes: u64,
}

/// `/proc/self/io` under `proc_root` (`Unsupported` without task I/O accounting).
pub fn read_self_io(proc_root: &Path) -> Reading<SelfIo> {
    match read_bounded(&proc_root.join("self").join("io"), PROC_SMALL_CAP) {
        Ok(s) => Reading::parsed(parse_self_io(&s)),
        Err(e) => Reading::from_io_error(&e),
    }
}

pub fn parse_self_io(s: &str) -> Option<SelfIo> {
    let (mut rchar, mut rb, mut wb) = (None, None, None);
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        let (k, v) = line.split_once(':')?;
        let slot = match k {
            "rchar" => &mut rchar,
            "read_bytes" => &mut rb,
            "write_bytes" => &mut wb,
            _ => continue,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(digits(v.trim())?);
    }
    Some(SelfIo { rchar: rchar?, read_bytes: rb?, write_bytes: wb? })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str = "   7       0 loop0 11 0 28 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n\
   8       0 sda 7275330 120 465966958 3000000 1835102 77 91265568 900000 2 1500000 3900000 0 0 0 0 10 20\n\
 252       0 dm-0 6209306 0 455045560 2000 4147401 0 1039536488 7000 0 3000 9000\n";

    #[test]
    fn parses_11_15_and_17_counter_forms() {
        let d = parse(REAL).unwrap();
        assert_eq!(d.len(), 3);
        assert_eq!((d[1].major, d[1].minor, d[1].name.as_str()), (8, 0, "sda"));
        assert_eq!(
            (d[1].reads, d[1].sectors_read, d[1].read_ms, d[1].in_flight, d[1].io_ticks_ms),
            (7_275_330, 465_966_958, 3_000_000, 2, 1_500_000)
        );
        assert_eq!(d[2].weighted_ms, 9000, "11-counter form of older kernels");
    }

    #[test]
    fn malformed_truncated_and_hostile_lines_make_the_file_unavailable() {
        for bad in [
            "8 0 sda 1 2 3 4 5 6 7 8 9 10\n",
            "8 0 sda 1 2 3 4 5 6 7 8 9 10 x\n",
            "8 0 sda 1 2 3 4 5 6 7 8 9 10 11 -1\n",
            "-8 0 sda 1 2 3 4 5 6 7 8 9 10 11\n",
            "4294967296 0 sda 1 2 3 4 5 6 7 8 9 10 11\n",
            "8 0 sda 1 2 3 4 5 6 7 8 9 10 99999999999999999999999\n",
            "8 0\n",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        let long_name = format!("8 0 {} 1 2 3 4 5 6 7 8 9 10 11\n", "a".repeat(MAX_NAME + 1));
        assert_eq!(parse(&long_name), None);
        assert_eq!(parse(""), Some(vec![]), "no block devices is a valid state");
    }

    #[test]
    fn device_count_is_capped() {
        let line = "8 0 sda 1 2 3 4 5 6 7 8 9 10 11\n";
        assert_eq!(parse(&line.repeat(MAX_DEVICES)).map(|v| v.len()), Some(MAX_DEVICES));
        assert_eq!(parse(&line.repeat(MAX_DEVICES + 1)), None);
    }

    fn dev(reads: u64, read_ms: u64, writes: u64, write_ms: u64, in_flight: u64, ticks: u64) -> DiskCounters {
        DiskCounters {
            major: 8,
            name: "sda".into(),
            reads,
            sectors_read: reads * 8,
            read_ms,
            writes,
            sectors_written: writes * 8,
            write_ms,
            in_flight,
            io_ticks_ms: ticks,
            ..DiskCounters::default()
        }
    }

    #[test]
    fn delta_gives_inflight_latency_and_utilisation() {
        let a = dev(100, 50, 10, 20, 0, 1000);
        let b = dev(300, 250, 10, 20, 4, 1500);
        let x = b.delta(&a, 1000).unwrap();
        assert_eq!(x.in_flight, 4);
        assert_eq!(x.completed, 200);
        assert_eq!(x.latency, Latency::MeanUs(1000), "200 ms over 200 requests");
        assert_eq!(x.utilisation_permille, 500);
        assert_eq!(x.read_bytes, 200 * 8 * 512);
        let idle = a.delta(&a, 1000).unwrap();
        assert_eq!((idle.latency, idle.utilisation_permille), (Latency::Idle, 0), "no completion: idle, a measured state");
        let busy_idle = dev(100, 50, 10, 20, 3, 1400).delta(&a, 1000).unwrap();
        assert_eq!((busy_idle.latency, busy_idle.in_flight), (Latency::Idle, 3), "requests in flight, none completed: still idle latency");
        let saturated = dev(101, 50, 10, 20, 9, 9000);
        assert_eq!(saturated.delta(&a, 1000).map(|d| d.utilisation_permille), Some(1000), "capped");
    }

    #[test]
    fn delta_refuses_resets_other_devices_and_empty_intervals() {
        let a = dev(100, 50, 10, 20, 0, 1000);
        let reset = dev(5, 1, 0, 0, 0, 10);
        assert_eq!(reset.delta(&a, 1000), None);
        let other = DiskCounters { minor: 16, ..a.clone() };
        assert_eq!(other.delta(&a, 1000), None);
        assert_eq!(a.delta(&a, 0), None);
    }

    #[test]
    fn merge_of_pool_members() {
        let a0 = dev(100, 50, 10, 20, 0, 1000);
        let b0 = dev(200, 150, 0, 0, 0, 700);
        let a = dev(200, 150, 10, 20, 1, 1900).delta(&a0, 1000).unwrap();
        let b = dev(300, 450, 0, 0, 2, 900).delta(&b0, 1000).unwrap();
        let m = DeviceDelta::merge(&[a, b]).unwrap();
        assert_eq!((m.in_flight, m.completed, m.busy_ms), (3, 200, 400));
        assert_eq!(m.latency, Latency::MeanUs(2000), "400 ms over 200 requests");
        let idle = a0.delta(&a0, 1000).unwrap();
        assert_eq!(DeviceDelta::merge(&[idle, idle]).map(|m| m.latency), Some(Latency::Idle));
        assert_eq!(DeviceDelta::merge(&[idle, b]).map(|m| m.latency), Some(Latency::MeanUs(3000)), "300 ms over 100 requests");
        assert_eq!(m.utilisation_permille, 900, "busiest member");
        assert_eq!(DeviceDelta::merge(&[]), None);
        let other = DeviceDelta { interval_ms: 2000, ..b };
        assert_eq!(DeviceDelta::merge(&[a, other]), None, "different intervals");
        let huge = DeviceDelta { in_flight: u64::MAX, ..b };
        assert_eq!(DeviceDelta::merge(&[a, huge]), None);
    }

    #[test]
    fn self_io_parses_and_refuses_malformed() {
        let real = "rchar: 7088\nwchar: 0\nsyscr: 10\nsyscw: 0\nread_bytes: 4096\nwrite_bytes: 0\ncancelled_write_bytes: 0\n";
        assert_eq!(parse_self_io(real), Some(SelfIo { rchar: 7088, read_bytes: 4096, write_bytes: 0 }));
        for bad in [
            "",
            "rchar: 1\nread_bytes: 2\n",
            "rchar: 1\nread_bytes: x\nwrite_bytes: 0\n",
            "rchar 1\n",
            "rchar: 1\nrchar: 1\nread_bytes: 2\nwrite_bytes: 0\n",
        ] {
            assert_eq!(parse_self_io(bad), None, "{bad:?}");
        }
    }
}
