// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: NFS client statistics probe: bounded parse of /proc/self/mountstats per-operation counters (operations, retransmissions, timeouts, round-trip time)
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — mountstats parser, interval delta and fixture tests
// =============================================================================
//! NFS client statistics from `/proc/self/mountstats`.
//!
//! Each mount starts with `device <source> mounted on <mount point> with fstype <type>
//! [statvers=<v>]`. NFS mounts carry an `RPC iostats` section whose `per-op statistics`
//! lines read `<OP>: ops transmissions major_timeouts bytes_sent bytes_recv queue_ms
//! rtt_ms execute_ms [errors]` (cumulative). This probe sums the operations of each NFS
//! mount; [`OpTotals::delta`] turns two snapshots into an interval: operations completed,
//! retransmissions, major timeouts and the mean round-trip time per operation. Nothing is
//! sent to the server: the kernel's counters are only read.
//!
//! The file is capped at [`MOUNTSTATS_CAP`] bytes and [`MAX_MOUNTS`] mounts; any malformed
//! `device` or per-operation line makes the whole file unavailable. Other lines are
//! ignored (they differ between kernel versions).

use std::path::Path;

use super::diskstats::Latency;
use super::psi::digits;
use super::read_bounded;
use super::reading::Reading;
use super::topology::unescape;

/// Byte cap for `/proc/self/mountstats` (about 5 KiB per NFS mount, 60 bytes otherwise).
pub const MOUNTSTATS_CAP: usize = 4 * 1024 * 1024;
/// Most mounts accepted.
pub const MAX_MOUNTS: usize = 65_536;
/// Most per-operation lines accepted per mount.
const MAX_OPS: usize = 256;

/// Cumulative per-operation counters of one NFS mount, summed over all operations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpTotals {
    pub ops: u64,
    pub transmissions: u64,
    pub major_timeouts: u64,
    /// Cumulative round-trip time, milliseconds.
    pub rtt_ms: u64,
}

/// One interval of an NFS endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpDelta {
    pub ops: u64,
    /// Transmissions beyond the first of each operation.
    pub retransmissions: u64,
    pub major_timeouts: u64,
    /// Mean round-trip time per operation; [`Latency::Idle`] when no operation completed.
    pub latency: Latency,
}

impl OpTotals {
    /// Sum of two mounts' totals; `None` on overflow.
    pub fn add(&self, o: &OpTotals) -> Option<OpTotals> {
        Some(OpTotals {
            ops: self.ops.checked_add(o.ops)?,
            transmissions: self.transmissions.checked_add(o.transmissions)?,
            major_timeouts: self.major_timeouts.checked_add(o.major_timeouts)?,
            rtt_ms: self.rtt_ms.checked_add(o.rtt_ms)?,
        })
    }

    /// The interval from `prev` to `self`; `None` if a counter went backwards (remount,
    /// counter reset) or retransmissions would be negative.
    pub fn delta(&self, prev: &OpTotals) -> Option<OpDelta> {
        let ops = self.ops.checked_sub(prev.ops)?;
        let trans = self.transmissions.checked_sub(prev.transmissions)?;
        let rtt = self.rtt_ms.checked_sub(prev.rtt_ms)?;
        Some(OpDelta {
            ops,
            retransmissions: trans.checked_sub(ops)?,
            major_timeouts: self.major_timeouts.checked_sub(prev.major_timeouts)?,
            latency: if ops == 0 {
                Latency::Idle
            } else {
                Latency::MeanUs((u128::from(rtt) * 1000 / u128::from(ops)).min(u128::from(u64::MAX)) as u64)
            },
        })
    }
}

/// One mount of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountStats {
    /// Mount source (`server:/export`), escapes decoded.
    pub source: String,
    pub fstype: String,
    /// Totals of the per-operation statistics; `None` for a mount without them (every
    /// filesystem other than NFS).
    pub totals: Option<OpTotals>,
}

/// `/proc/self/mountstats` under `proc_root`.
pub fn read(proc_root: &Path) -> Reading<Vec<MountStats>> {
    match read_bounded(&proc_root.join("self").join("mountstats"), MOUNTSTATS_CAP) {
        Ok(s) => Reading::parsed(parse(&s)),
        Err(e) => Reading::from_io_error(&e),
    }
}

pub fn parse(s: &str) -> Option<Vec<MountStats>> {
    let mut out: Vec<MountStats> = Vec::new();
    let mut in_ops = false;
    let mut n_ops = 0;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("device ") {
            if out.len() == MAX_MOUNTS {
                return None;
            }
            out.push(parse_device(rest)?);
            in_ops = false;
            n_ops = 0;
            continue;
        }
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let cur = out.last_mut()?;
        if t == "per-op statistics" {
            if cur.totals.is_some() {
                return None;
            }
            cur.totals = Some(OpTotals::default());
            in_ops = true;
            continue;
        }
        if !in_ops {
            continue;
        }
        let (name, nums) = t.split_once(':')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
            return None;
        }
        n_ops += 1;
        if n_ops > MAX_OPS {
            return None;
        }
        let v: Vec<u64> = nums.split_ascii_whitespace().map(digits).collect::<Option<_>>()?;
        if v.len() < 8 {
            return None;
        }
        let op = OpTotals { ops: v[0], transmissions: v[1], major_timeouts: v[2], rtt_ms: v[6] };
        let totals = cur.totals.as_mut()?;
        *totals = totals.add(&op)?;
    }
    Some(out)
}

/// `<source> mounted on <mount point> with fstype <type> [statvers=<v>]`.
fn parse_device(rest: &str) -> Option<MountStats> {
    let t: Vec<&str> = rest.split(' ').collect();
    let (src, mounted, on, _mp, with, fst, ty) = (t.first()?, t.get(1)?, t.get(2)?, t.get(3)?, t.get(4)?, t.get(5)?, t.get(6)?);
    if (*mounted, *on, *with, *fst) != ("mounted", "on", "with", "fstype") || t.len() > 8 {
        return None;
    }
    if ty.is_empty() || ty.len() > 64 || !ty.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    unescape(t[3])?;
    Some(MountStats { source: unescape(src)?, fstype: (*ty).to_string(), totals: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str = "device sysfs mounted on /sys with fstype sysfs\n\
device fs1:/export mounted on /mnt/my\\040nfs with fstype nfs4 statvers=1.1\n\
\topts:\trw,vers=4.2\n\
\tage:\t100\n\
\tRPC iostats version: 1.1  p/v: 100003/4 (nfs)\n\
\txprt:\ttcp 0 1 2 0 0 3 3 0 3 0 2 0 0\n\
\tper-op statistics\n\
\t        NULL: 0 0 0 0 0 0 0 0\n\
\t        READ: 100 102 1 12000 409600 5 300 320 0\n\
\t     GETATTR: 50 50 0 6000 9000 1 100 110\n\
device /dev/sda1 mounted on /boot with fstype ext4\n";

    #[test]
    fn parses_nfs_totals_and_ignores_other_mounts() {
        let m = parse(REAL).unwrap();
        assert_eq!(m.len(), 3);
        assert_eq!((m[0].fstype.as_str(), m[0].totals), ("sysfs", None));
        assert_eq!(m[1].source, "fs1:/export");
        assert_eq!(m[1].totals, Some(OpTotals { ops: 150, transmissions: 152, major_timeouts: 1, rtt_ms: 400 }));
        assert_eq!(m[2].totals, None);
        assert_eq!(parse(""), Some(vec![]));
    }

    #[test]
    fn malformed_lines_make_the_file_unavailable() {
        for bad in [
            "device x mounted at /a with fstype nfs\n",
            "device x mounted on /a with fstype\n",
            "\tper-op statistics\n",
            "device x mounted on /a with fstype nfs\n\tper-op statistics\n\tREAD: 1 2 3\n",
            "device x mounted on /a with fstype nfs\n\tper-op statistics\n\tREAD: 1 2 3 4 5 6 x 8\n",
            "device x mounted on /a with fstype nfs\n\tper-op statistics\n\tread: 1 2 3 4 5 6 7 8\n",
            "device x mounted on /a with fstype nfs\n\tper-op statistics\n\tper-op statistics\n",
            "device x mounted on /a\\9 with fstype nfs\n",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        let many =
            "device x mounted on /a with fstype nfs\n\tper-op statistics\n".to_string() + &"\tREAD: 1 1 0 0 0 0 0 0\n".repeat(MAX_OPS + 1);
        assert_eq!(parse(&many), None, "operation lines capped");
    }

    #[test]
    fn delta_latency_idle_and_resets() {
        let a = OpTotals { ops: 100, transmissions: 100, major_timeouts: 0, rtt_ms: 200 };
        let b = OpTotals { ops: 150, transmissions: 153, major_timeouts: 2, rtt_ms: 300 };
        let d = b.delta(&a).unwrap();
        assert_eq!((d.ops, d.retransmissions, d.major_timeouts, d.latency), (50, 3, 2, Latency::MeanUs(2000)));
        assert_eq!(a.delta(&a).map(|d| d.latency), Some(Latency::Idle), "no operation: idle, not unavailable");
        assert_eq!(a.delta(&b), None, "counters going backwards");
        let odd = OpTotals { transmissions: 120, ..b };
        assert_eq!(odd.delta(&a), None, "fewer transmissions than operations");
    }

    #[test]
    fn missing_file_is_unsupported() {
        assert_eq!(read(Path::new("/nonexistent-imvscan-ms")), Reading::Unsupported);
    }
}
