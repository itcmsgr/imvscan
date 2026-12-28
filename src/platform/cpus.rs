// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: CPU probe: bounded read and strict parse of the online CPU list and the process's CPU affinity
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — CPU list parser, online and affinity probes with unit tests
// =============================================================================
//! CPUs the host has online (`/sys/devices/system/cpu/online`) and CPUs this process may
//! run on (`Cpus_allowed_list` in `/proc/self/status`). Both are kernel CPU lists such as
//! `0-3,8,10-11`. The cgroup CPU quota is read by `platform::cgroup`.

use std::path::Path;

use super::psi::digits;
use super::reading::Reading;
use super::{PROC_SMALL_CAP, read_bounded};

/// Byte cap for the sysfs CPU list.
pub const CPU_LIST_CAP: usize = 4096;
/// Highest CPU id accepted.
pub const MAX_CPU_ID: u64 = 65_535;

/// Number of CPUs in a kernel CPU list: comma-separated ids and inclusive ranges, strictly
/// increasing and not overlapping. `None` for an empty, malformed or out-of-range list.
pub fn parse_cpu_list(s: &str) -> Option<u32> {
    let s = s.trim();
    if s.is_empty() || s.len() > CPU_LIST_CAP {
        return None;
    }
    let mut count: u64 = 0;
    let mut next_min: u64 = 0;
    for part in s.split(',') {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (digits(a)?, digits(b)?),
            None => {
                let a = digits(part)?;
                (a, a)
            }
        };
        if a < next_min || b < a || b > MAX_CPU_ID {
            return None;
        }
        count += b - a + 1;
        next_min = b + 1;
    }
    u32::try_from(count).ok()
}

/// Online CPUs under `sys_root` (normally `/sys`).
pub fn read_online(sys_root: &Path) -> Reading<u32> {
    match read_bounded(&sys_root.join("devices").join("system").join("cpu").join("online"), CPU_LIST_CAP) {
        Ok(s) => Reading::parsed(parse_cpu_list(&s)),
        Err(e) => Reading::from_io_error(&e),
    }
}

/// CPU time of the whole host since the start, all CPUs together, in clock ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostTicks {
    /// Everything but idle time and waiting for a disk. Time that a hypervisor took counts as busy.
    pub busy: u64,
    pub total: u64,
}

/// Byte cap for `/proc/stat` (one number per interrupt, one line per CPU).
const STAT_CAP: usize = 1024 * 1024;

/// The first line of `/proc/stat`.
pub fn read_host_ticks(proc_root: &Path) -> Reading<HostTicks> {
    match read_bounded(&proc_root.join("stat"), STAT_CAP) {
        Ok(s) => Reading::parsed(parse_host_ticks(&s)),
        Err(e) => Reading::from_io_error(&e),
    }
}

/// user nice system idle iowait irq softirq steal; the guest times after them are part of user and nice.
pub fn parse_host_ticks(s: &str) -> Option<HostTicks> {
    let mut t = s.lines().next()?.split_ascii_whitespace();
    if t.next()? != "cpu" {
        return None;
    }
    let mut v = [0u64; 8];
    for slot in &mut v {
        *slot = digits(t.next()?)?;
    }
    let total = v.iter().try_fold(0u64, |a, n| a.checked_add(*n))?;
    Some(HostTicks { busy: total - v[3] - v[4], total })
}

/// CPUs this process may run on, from `<proc_root>/self/status`. A status file without the
/// key is `Unsupported`; a repeated or malformed key is `Error`.
pub fn read_affinity(proc_root: &Path) -> Reading<u32> {
    match read_bounded(&proc_root.join("self").join("status"), PROC_SMALL_CAP) {
        Ok(s) => parse_affinity(&s),
        Err(e) => Reading::from_io_error(&e),
    }
}

pub fn parse_affinity(status: &str) -> Reading<u32> {
    let mut found = None;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Cpus_allowed_list:") {
            if found.is_some() {
                return Reading::Error;
            }
            found = Some(parse_cpu_list(v));
        }
    }
    match found {
        None => Reading::Unsupported,
        Some(c) => Reading::parsed(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_lists() {
        assert_eq!(parse_cpu_list("0-55\n"), Some(56));
        assert_eq!(parse_cpu_list("0"), Some(1));
        assert_eq!(parse_cpu_list("0-3,8,10-11"), Some(7));
        for bad in ["", "\n", "3-1", "0-3,2", "0,0", "a", "0-", "-1", "0,,1", "0-65536", "1 2"] {
            assert_eq!(parse_cpu_list(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn affinity_from_status() {
        assert_eq!(parse_affinity("Name:\tx\nCpus_allowed:\tff\nCpus_allowed_list:\t0-7\n"), Reading::Known(8));
        assert_eq!(parse_affinity("Name:\tx\n"), Reading::Unsupported);
        assert_eq!(parse_affinity("Cpus_allowed_list:\t0-x\n"), Reading::Error);
        assert_eq!(parse_affinity("Cpus_allowed_list:\t0\nCpus_allowed_list:\t1\n"), Reading::Error);
    }

    #[test]
    fn missing_files_are_unsupported_never_guessed() {
        let none = Path::new("/nonexistent-imvscan-cpus");
        assert_eq!(read_online(none), Reading::Unsupported);
        assert_eq!(read_affinity(none), Reading::Unsupported);
    }
}
