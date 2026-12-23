// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Host memory probe: bounded read and strict parse of /proc/meminfo (total, available, swap)
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — meminfo parser, bounds and fixture tests
// =============================================================================
//! Host memory from `/proc/meminfo`: `MemTotal`, `MemAvailable`, `SwapTotal`, `SwapFree`
//! (kB in the file, bytes here), and swap activity from `/proc/vmstat` (`pswpin`,
//! `pswpout`, cumulative pages).
//!
//! Each meminfo field is independent: a field the kernel does not report (`MemAvailable`
//! before Linux 3.14) is `Unsupported` and is never estimated from other fields. A
//! malformed value of one of these four keys, or a repeated key, makes every field `Error`;
//! other lines are ignored. A file that cannot be read gives every field the state of the
//! read failure.

use std::path::Path;

use super::psi::digits;
use super::read_bounded;
use super::reading::Reading;

/// Byte cap (real size about 1.5 KiB).
pub const MEMINFO_CAP: usize = 64 * 1024;
/// Byte cap for `/proc/vmstat` (real size about 4 KiB).
pub const VMSTAT_CAP: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    pub total_bytes: Reading<u64>,
    pub available_bytes: Reading<u64>,
    pub swap_total_bytes: Reading<u64>,
    pub swap_free_bytes: Reading<u64>,
}

impl MemInfo {
    /// Every field in the same state (a file that could not be read or parsed).
    pub fn all(r: Reading<u64>) -> Self {
        MemInfo { total_bytes: r, available_bytes: r, swap_total_bytes: r, swap_free_bytes: r }
    }
}

/// `/proc/meminfo` under `proc_root`.
pub fn read(proc_root: &Path) -> MemInfo {
    match read_bounded(&proc_root.join("meminfo"), MEMINFO_CAP) {
        Ok(s) => parse(&s).unwrap_or(MemInfo::all(Reading::Error)),
        Err(e) => MemInfo::all(Reading::from_io_error(&e)),
    }
}

/// Parse meminfo; `None` = malformed (or none of the four keys present). A key the file
/// does not contain is `Unsupported`.
pub fn parse(s: &str) -> Option<MemInfo> {
    let mut v: [Option<u64>; 4] = [None; 4];
    for line in s.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            if line.trim().is_empty() {
                continue;
            }
            return None;
        };
        let i = match key {
            "MemTotal" => 0,
            "MemAvailable" => 1,
            "SwapTotal" => 2,
            "SwapFree" => 3,
            _ => continue,
        };
        if v[i].is_some() {
            return None;
        }
        let mut t = rest.split_ascii_whitespace();
        let (Some(n), Some("kB"), None) = (t.next(), t.next(), t.next()) else {
            return None;
        };
        v[i] = Some(digits(n)?.checked_mul(1024)?);
    }
    if v.iter().all(Option::is_none) {
        return None;
    }
    let r = |x: Option<u64>| x.map_or(Reading::Unsupported, Reading::Known);
    Some(MemInfo { total_bytes: r(v[0]), available_bytes: r(v[1]), swap_total_bytes: r(v[2]), swap_free_bytes: r(v[3]) })
}

/// Cumulative swap activity (pages swapped in and out since boot).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwapCounters {
    pub pages_in: u64,
    pub pages_out: u64,
}

/// `/proc/vmstat` under `proc_root`: `pswpin` and `pswpout`.
pub fn read_vmstat(proc_root: &Path) -> Reading<SwapCounters> {
    match read_bounded(&proc_root.join("vmstat"), VMSTAT_CAP) {
        Ok(s) => parse_vmstat(&s),
        Err(e) => Reading::from_io_error(&e),
    }
}

/// `key value` per line. Both keys present: known; neither: unsupported (a kernel without
/// swap support); one, a repeat or a malformed value: error.
pub fn parse_vmstat(s: &str) -> Reading<SwapCounters> {
    let (mut pin, mut pout) = (None, None);
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        let mut t = line.split_ascii_whitespace();
        let (Some(k), Some(val), None) = (t.next(), t.next(), t.next()) else { return Reading::Error };
        let slot = match k {
            "pswpin" => &mut pin,
            "pswpout" => &mut pout,
            _ => continue,
        };
        if slot.is_some() {
            return Reading::Error;
        }
        let Some(n) = digits(val) else { return Reading::Error };
        *slot = Some(n);
    }
    match (pin, pout) {
        (Some(pages_in), Some(pages_out)) => Reading::Known(SwapCounters { pages_in, pages_out }),
        (None, None) => Reading::Unsupported,
        _ => Reading::Error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    const REAL: &str = "MemTotal:       32768272 kB\nMemFree:         1234567 kB\nMemAvailable:   20000000 kB\n\
Buffers:          100000 kB\nSwapTotal:       4194300 kB\nSwapFree:        4194300 kB\nHugePages_Total:       0\n";

    #[test]
    fn parses_the_four_fields_in_bytes() {
        assert_eq!(
            parse(REAL),
            Some(MemInfo {
                total_bytes: Reading::Known(32_768_272 * 1024),
                available_bytes: Reading::Known(20_000_000 * 1024),
                swap_total_bytes: Reading::Known(4_194_300 * 1024),
                swap_free_bytes: Reading::Known(4_194_300 * 1024),
            })
        );
    }

    #[test]
    fn old_kernel_without_mem_available_is_not_estimated() {
        let m = parse("MemTotal: 1000 kB\nMemFree: 900 kB\nCached: 50 kB\n");
        assert_eq!(m.map(|m| (m.total_bytes, m.available_bytes)), Some((Reading::Known(1_024_000), Reading::Unsupported)));
    }

    #[test]
    fn malformed_truncated_and_hostile_values_are_unavailable() {
        for bad in [
            "",
            "Cached: 1 kB\n",
            "MemTotal: 1000\n",
            "MemTotal: 1000 MB\n",
            "MemTotal: -1 kB\n",
            "MemTotal: 1000 kB extra\n",
            "MemTotal: 1000 kB\nMemTotal: 1000 kB\n",
            "MemTotal: 99999999999999999999 kB\n",
            "MemTotal: 18446744073709551615 kB\n",
            "MemTotal 1000 kB\n",
            "MemTotal: 10",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn unreadable_file_states() {
        let base = PrivateDir::new("meminfo");
        assert_eq!(read(&base), MemInfo::all(Reading::Unsupported), "no file");
        assert_eq!(read_vmstat(&base), Reading::Unsupported);
        std::fs::write(base.join("meminfo"), "MemTotal: x kB\n").unwrap();
        assert_eq!(read(&base), MemInfo::all(Reading::Error), "malformed");
        std::fs::create_dir_all(base.join("vmstat")).unwrap();
        assert_eq!(read_vmstat(&base), Reading::Error, "not a regular file");
    }

    #[test]
    fn vmstat_swap_counters() {
        let real = "nr_free_pages 1\npswpin 3629782\npswpout 6267630\nnr_foo 2\n";
        assert_eq!(parse_vmstat(real), Reading::Known(SwapCounters { pages_in: 3_629_782, pages_out: 6_267_630 }));
        assert_eq!(parse_vmstat("nr_free_pages 1\n"), Reading::Unsupported, "kernel without swap support");
        for bad in ["pswpin 1\n", "pswpin 1\npswpin 1\npswpout 1\n", "pswpin x\npswpout 1\n", "pswpin 1 2\npswpout 1\n"] {
            assert_eq!(parse_vmstat(bad), Reading::Error, "{bad:?}");
        }
    }
}
