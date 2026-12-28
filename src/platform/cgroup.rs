// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Own-cgroup probe: locate the process's cgroup (v2, v1 or hybrid) and read CPU quota, memory limits and usage, memory headroom, io.stat and pressure
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — cgroup v1/v2 location and parsers, bounds and fixture tests
// =============================================================================
//! The process's own cgroup.
//!
//! Membership comes from `/proc/self/cgroup` (`0::/path` for v2; `N:controllers:/path`
//! for v1). The hierarchy is expected at the standard mount point (`/sys/fs/cgroup`, or a
//! test root): v2 at the root when it holds `cgroup.controllers`, otherwise at `unified/`
//! (hybrid); a v1 controller at `<root>/<controller list>` or `<root>/<controller>`. A
//! controller attached to v1 is read there, otherwise from v2.
//!
//! Every value is a [`Reading`] (BUDGET.md §8.1); nothing unreadable is ever "no limit":
//! - `Unlimited` only where the kernel says so: `max`, a v1 quota of `-1`, the v1
//!   page-counter maximum, or a controller that is not enabled at a level (v2
//!   `cgroup.controllers`) or not attached to the process at all (`/proc/self/cgroup`).
//! - `Unknown` when a level that can bind is not visible: the own cgroup directory does not
//!   exist under the mount (a container without a namespace view), or the visible root of
//!   the hierarchy is itself a non-root cgroup (a cgroup namespace: v2 root with
//!   `cgroup.type`, v1 root without `release_agent`), so ancestors above it are hidden.
//! - `Unsupported` when the layout has no such value (no `/proc/self/cgroup`, `memory.high`
//!   or swap values on v1, `memory.swap.*` without swap accounting).
//! - `Error` for anything that cannot be read or parsed, including a limit file that is
//!   missing although its controller is enabled at that level.
//!
//! Effective limits are the smallest over the own cgroup and its ancestors, because any of
//! them can bind; the memory headroom is the smallest `limit - usage` over the same chain.
//! Every file is read with a byte cap; the walk is bounded by [`MAX_DEPTH`]. Presence is
//! tested with `reading::presence`, so a permission error is an `Error`, never "absent".

use std::path::{Path, PathBuf};

use super::psi::{self, Psi, Resource, digits};
use super::read_bounded;
use super::reading::{Reading, presence as present};

/// Byte cap for one single-value cgroup file.
pub const CGROUP_FILE_CAP: usize = 4096;
/// Byte cap for `io.stat` (about 80 bytes per device).
pub const IO_STAT_CAP: usize = 64 * 1024;
/// Byte cap for `/proc/self/cgroup`.
pub const PROC_CGROUP_CAP: usize = 16 * 1024;
/// Deepest cgroup path accepted (components).
pub const MAX_DEPTH: usize = 32;
/// Most `/proc/self/cgroup` lines and `io.stat` devices accepted.
const MAX_LINES: usize = 64;
const MAX_IO_DEVICES: usize = 1024;
/// A v1 limit at or above this is the kernel's "unlimited" (page-counter maximum).
const V1_UNLIMITED: u64 = 1 << 62;

/// CPU bandwidth limit of one cgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuQuota {
    /// Run time allowed per period, microseconds; `None` = no quota (`max`).
    pub quota_us: Option<u64>,
    pub period_us: u64,
}

impl CpuQuota {
    /// The quota in thousandths of a CPU (1500 = 1.5 CPUs); `Unlimited` without a quota.
    pub fn millicpus(&self) -> Reading<u64> {
        match self.quota_us {
            None => Reading::Unlimited,
            Some(q) => Reading::Known((u128::from(q) * 1000 / u128::from(self.period_us.max(1))).min(u128::from(u64::MAX)) as u64),
        }
    }
}

/// One `io.stat` line (cgroup v2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoStat {
    pub major: u32,
    pub minor: u32,
    pub rbytes: u64,
    pub wbytes: u64,
    pub rios: u64,
    pub wios: u64,
}

/// Which hierarchies the process is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Version {
    V2,
    V1,
    Hybrid,
}

/// Parsed `/proc/self/cgroup`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Membership {
    /// v2 path (`0::/path`).
    pub v2: Option<String>,
    /// v1 `(controller list, path)` of the hierarchy holding `memory`.
    pub v1_memory: Option<(String, String)>,
    /// v1 `(controller list, path)` of the hierarchy holding `cpu`.
    pub v1_cpu: Option<(String, String)>,
}

impl Membership {
    pub fn version(&self) -> Option<Version> {
        let v1 = self.v1_memory.is_some() || self.v1_cpu.is_some();
        match (self.v2.is_some(), v1) {
            (true, false) => Some(Version::V2),
            (false, true) => Some(Version::V1),
            (true, true) => Some(Version::Hybrid),
            (false, false) => None,
        }
    }
}

/// Parse `/proc/self/cgroup`. Malformed lines make it unavailable; v1 hierarchies without
/// `memory` or `cpu` (and named ones such as `name=systemd`) are ignored.
pub fn parse_membership(s: &str) -> Option<Membership> {
    let mut m = Membership::default();
    for (i, line) in s.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        if i == MAX_LINES {
            return None;
        }
        let mut f = line.splitn(3, ':');
        let (id, ctl, path) = (f.next()?, f.next()?, f.next()?);
        digits(id)?;
        if !valid_path(path) {
            return None;
        }
        if ctl.is_empty() {
            if id != "0" || m.v2.is_some() {
                return None;
            }
            m.v2 = Some(path.to_string());
            continue;
        }
        if !ctl.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_,=".contains(&b)) {
            return None;
        }
        let names: Vec<&str> = ctl.split(',').collect();
        for (want, slot) in [("memory", &mut m.v1_memory), ("cpu", &mut m.v1_cpu)] {
            if names.contains(&want) {
                if slot.is_some() {
                    return None;
                }
                *slot = Some((ctl.to_string(), path.to_string()));
            }
        }
    }
    m.version().map(|_| m)
}

/// Absolute, normalised, bounded: `/`, or `/a/b` with no empty, `.` or `..` component.
fn valid_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix('/') else { return false };
    if p.len() > 4096 {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() <= MAX_DEPTH && parts.iter().all(|c| !c.is_empty() && *c != "." && *c != "..")
}

/// `dir` for `path` under `base` and the chain own → ancestors, excluding `base` itself.
fn chain(base: &Path, path: &str) -> Vec<PathBuf> {
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    (1..=comps.len()).rev().map(|n| comps[..n].iter().fold(base.to_path_buf(), |d, c| d.join(c))).collect()
}

/// One visible hierarchy of the process.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hier {
    /// The own cgroup directory.
    own: PathBuf,
    /// Levels that can bind, own first. The hierarchy root is included only when it is a
    /// non-root cgroup (namespace root).
    levels: Vec<PathBuf>,
    /// Ancestors above the visible root exist but cannot be seen (cgroup namespace).
    hidden_above: bool,
}

/// How the visible root of a hierarchy is recognised as the real root.
#[derive(Clone, Copy)]
enum RootTest {
    /// v2: `cgroup.type` exists on non-root cgroups only.
    V2,
    /// v1: `release_agent` exists on the root of a hierarchy only.
    V1,
}

fn hier(base: &Path, path: &str, test: RootTest) -> Reading<Hier> {
    let mut levels = chain(base, path);
    let own = levels.first().cloned().unwrap_or_else(|| base.to_path_buf());
    match present(&own) {
        Reading::Known(true) => {}
        Reading::Known(false) => return Reading::Unknown,
        _ => return Reading::Error,
    }
    let root_is_real = match test {
        RootTest::V2 => present(&base.join("cgroup.type")).map(|t| !t),
        RootTest::V1 => present(&base.join("release_agent")),
    };
    let Reading::Known(real) = root_is_real else { return Reading::Error };
    if !real {
        levels.push(base.to_path_buf());
    }
    Reading::Known(Hier { own, levels, hidden_above: !real })
}

/// The memory or CPU controller's hierarchy for this process.
enum Ctl<'a> {
    V1(&'a Reading<Hier>),
    V2(&'a Reading<Hier>),
    /// The controller is not attached to the process in any hierarchy.
    Detached,
}

/// The process's cgroup, located once; values are read on demand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup {
    version: Version,
    v2: Option<Reading<Hier>>,
    v1_memory: Option<Reading<Hier>>,
    v1_cpu: Option<Reading<Hier>>,
}

/// The state of a missing reading as a reading of another type.
fn missing_as<T, U>(r: &Reading<T>) -> Reading<U> {
    Reading::<U>::worst_missing(r, r).unwrap_or(Reading::Error)
}

/// A file that must exist because its controller is enabled: absence is an error.
fn required<T>(r: Reading<T>) -> Reading<T> {
    match r {
        Reading::Unsupported => Reading::Error,
        other => other,
    }
}

/// The memory limit of the cgroup of this process and of those above it, and the memory that is free on the server.
pub fn own_memory() -> (Reading<u64>, Reading<u64>) {
    let proc = Path::new("/proc");
    let limit = Cgroup::locate(proc, Path::new("/sys/fs/cgroup")).and_then(|c| c.memory_max());
    (limit, super::meminfo::read(proc).available_bytes)
}

impl Cgroup {
    /// Locate the own cgroup from `<proc_root>/self/cgroup` and the hierarchy under
    /// `cgroup_root` (normally `/sys/fs/cgroup`). No `/proc/self/cgroup` (a kernel without
    /// cgroups) is `Unsupported`; an unreadable or malformed one is `Error`.
    pub fn locate(proc_root: &Path, cgroup_root: &Path) -> Reading<Cgroup> {
        match read_bounded(&proc_root.join("self").join("cgroup"), PROC_CGROUP_CAP) {
            Ok(s) => match parse_membership(&s) {
                Some(m) => Self::from_membership(&m, cgroup_root),
                None => Reading::Error,
            },
            Err(e) => Reading::from_io_error(&e),
        }
    }

    pub fn from_membership(m: &Membership, cgroup_root: &Path) -> Reading<Cgroup> {
        let Some(version) = m.version() else { return Reading::Error };
        let v2 = m.v2.as_ref().map(|p| {
            let mut found = Reading::Unknown;
            for b in [cgroup_root.to_path_buf(), cgroup_root.join("unified")] {
                match present(&b.join("cgroup.controllers")) {
                    Reading::Known(true) => {
                        found = hier(&b, p, RootTest::V2);
                        break;
                    }
                    Reading::Known(false) => {}
                    _ => {
                        found = Reading::Error;
                        break;
                    }
                }
            }
            found
        });
        let v1 = |(ctl, path): &(String, String), single: &str| -> Reading<Hier> {
            for b in [cgroup_root.join(ctl), cgroup_root.join(single)] {
                match present(&b) {
                    Reading::Known(true) => return hier(&b, path, RootTest::V1),
                    Reading::Known(false) => {}
                    _ => return Reading::Error,
                }
            }
            Reading::Unknown
        };
        let v1_memory = m.v1_memory.as_ref().map(|x| v1(x, "memory"));
        let v1_cpu = m.v1_cpu.as_ref().map(|x| v1(x, "cpu"));
        Reading::Known(Cgroup { version, v2, v1_memory, v1_cpu })
    }

    pub fn version(&self) -> Version {
        self.version
    }

    fn memory_ctl(&self) -> Ctl<'_> {
        match (&self.v1_memory, &self.v2) {
            (Some(h), _) => Ctl::V1(h),
            (None, Some(h)) => Ctl::V2(h),
            (None, None) => Ctl::Detached,
        }
    }

    /// The hierarchy that holds the memory controller (`V1` or `V2`); `Unsupported` when no
    /// memory controller is attached to the process.
    pub fn memory_hierarchy(&self) -> Reading<Version> {
        match self.memory_ctl() {
            Ctl::V1(_) => Reading::Known(Version::V1),
            Ctl::V2(_) => Reading::Known(Version::V2),
            Ctl::Detached => Reading::Unsupported,
        }
    }

    /// Effective CPU quota in thousandths of a CPU: the smallest over the own cgroup and
    /// its ancestors (v1 `cpu.cfs_*` if `cpu` is attached there, else v2 `cpu.max`).
    pub fn cpu_quota_millicpus(&self) -> Reading<u64> {
        match (&self.v1_cpu, &self.v2) {
            (Some(h), _) => chain_min(h, v1_cpu_level),
            (None, Some(h)) => chain_min(h, |d| {
                v2_enabled(d, "cpu").and_then(|on| {
                    if !on {
                        return Reading::Unlimited;
                    }
                    required(text(&d.join("cpu.max"))).and_then(|v| Reading::parsed(parse_cpu_max(&v))).and_then(|q| q.millicpus())
                })
            }),
            (None, None) => Reading::Unlimited,
        }
    }

    /// Effective hard memory limit (v2 `memory.max`, v1 `memory.limit_in_bytes`): the
    /// smallest over the own cgroup and its ancestors.
    pub fn memory_max(&self) -> Reading<u64> {
        match self.memory_ctl() {
            Ctl::V1(h) => chain_min(h, v1_mem_limit),
            Ctl::V2(h) => chain_min(h, |d| v2_limit(d, "memory", "memory.max", true)),
            Ctl::Detached => Reading::Unlimited,
        }
    }

    /// Effective memory throttling threshold (v2 `memory.high`), kept apart from the hard
    /// limit. `Unsupported` on v1, which has no such threshold.
    pub fn memory_high(&self) -> Reading<u64> {
        match self.memory_ctl() {
            Ctl::V1(_) => Reading::Unsupported,
            Ctl::V2(h) => chain_min(h, |d| v2_limit(d, "memory", "memory.high", true)),
            Ctl::Detached => Reading::Unlimited,
        }
    }

    /// Own-level memory usage (v2 `memory.current`, v1 `memory.usage_in_bytes`).
    pub fn memory_current(&self) -> Reading<u64> {
        match self.memory_ctl() {
            Ctl::V1(h) => h.as_ref().and_then(|h| required(number(&h.own.join("memory.usage_in_bytes")))),
            Ctl::V2(h) => h.as_ref().and_then(|h| v2_own_value(&h.own, "memory", "memory.current")),
            Ctl::Detached => Reading::Unsupported,
        }
    }

    /// Smallest `limit - usage` over the own cgroup and its ancestors that have a hard
    /// limit; `Unlimited` when no level has one.
    pub fn memory_headroom(&self) -> Reading<u64> {
        match self.memory_ctl() {
            Ctl::V1(h) => chain_min(h, |d| {
                v1_mem_limit(d).and_then(|m| required(number(&d.join("memory.usage_in_bytes"))).map(|c| m.saturating_sub(c)))
            }),
            Ctl::V2(h) => chain_min(h, |d| {
                v2_limit(d, "memory", "memory.max", true)
                    .and_then(|m| required(number(&d.join("memory.current"))).map(|c| m.saturating_sub(c)))
            }),
            Ctl::Detached => Reading::Unlimited,
        }
    }

    /// Effective swap limit (v2 `memory.swap.max`); `Unsupported` on v1 or without swap
    /// accounting.
    pub fn swap_max(&self) -> Reading<u64> {
        match self.memory_ctl() {
            Ctl::V1(_) => Reading::Unsupported,
            Ctl::V2(h) => chain_min(h, |d| v2_limit(d, "memory", "memory.swap.max", false)),
            Ctl::Detached => Reading::Unlimited,
        }
    }

    /// Own-level swap usage (v2 `memory.swap.current`).
    pub fn swap_current(&self) -> Reading<u64> {
        match self.memory_ctl() {
            Ctl::V2(h) => h.as_ref().and_then(|h| {
                v2_enabled(&h.own, "memory")
                    .and_then(|on| if on { number(&h.own.join("memory.swap.current")) } else { Reading::Unsupported })
            }),
            Ctl::V1(_) | Ctl::Detached => Reading::Unsupported,
        }
    }

    /// Own-level `io.stat` (v2 only; `Unsupported` where the io controller is not enabled).
    pub fn io_stat(&self) -> Reading<Vec<IoStat>> {
        let Some(h) = &self.v2 else { return Reading::Unsupported };
        h.as_ref().and_then(|h| {
            v2_enabled(&h.own, "io").and_then(|on| {
                if !on {
                    return Reading::Unsupported;
                }
                match read_bounded(&h.own.join("io.stat"), IO_STAT_CAP) {
                    Ok(s) => Reading::parsed(parse_io_stat(&s)),
                    Err(_) => Reading::Error,
                }
            })
        })
    }

    /// Own-level pressure (v2 only).
    pub fn pressure(&self, r: Resource) -> Reading<Psi> {
        let Some(h) = &self.v2 else { return Reading::Unsupported };
        h.as_ref().and_then(|h| psi::read_file(&h.own.join(format!("{}.pressure", r.file_name()))))
    }
}

/// The smallest limit over the levels of `h`; `Unknown` when levels above are hidden.
fn chain_min(h: &Reading<Hier>, level: impl Fn(&Path) -> Reading<u64>) -> Reading<u64> {
    let Reading::Known(h) = h else { return missing_as(h) };
    let start = if h.hidden_above { Reading::Unknown } else { Reading::Unlimited };
    h.levels.iter().fold(start, |acc, d| acc.min_limit(level(d)))
}

/// Whether controller `ctl` is enabled at v2 level `d` (its `cgroup.controllers`).
fn v2_enabled(d: &Path, ctl: &str) -> Reading<bool> {
    required(text(&d.join("cgroup.controllers"))).map(|s| s.split_ascii_whitespace().any(|c| c == ctl))
}

/// A v2 limit file at level `d`: `Unlimited` when the controller is not enabled there.
/// `must_exist`: the file exists whenever the controller is enabled (absence is an error);
/// otherwise absence means the kernel does not provide it (`Unsupported`).
fn v2_limit(d: &Path, ctl: &str, file: &str, must_exist: bool) -> Reading<u64> {
    v2_enabled(d, ctl).and_then(|on| {
        if !on {
            return Reading::Unlimited;
        }
        let v = text(&d.join(file));
        let v = if must_exist { required(v) } else { v };
        v.and_then(|v| parse_v2_limit(&v))
    })
}

fn v2_own_value(own: &Path, ctl: &str, file: &str) -> Reading<u64> {
    v2_enabled(own, ctl).and_then(|on| if on { required(number(&own.join(file))) } else { Reading::Unsupported })
}

fn v1_mem_limit(d: &Path) -> Reading<u64> {
    required(number(&d.join("memory.limit_in_bytes"))).and_then(|l| if l >= V1_UNLIMITED { Reading::Unlimited } else { Reading::Known(l) })
}

fn v1_cpu_level(d: &Path) -> Reading<u64> {
    let q = required(text(&d.join("cpu.cfs_quota_us")));
    let p = required(number(&d.join("cpu.cfs_period_us")));
    q.zip_with(p, |q, p| (q, p)).and_then(|(q, p)| {
        if p == 0 {
            return Reading::Error;
        }
        if q == "-1" {
            return Reading::Unlimited;
        }
        Reading::parsed(digits(&q)).and_then(|q| CpuQuota { quota_us: Some(q), period_us: p }.millicpus())
    })
}

/// One trimmed line (may be empty: an empty `cgroup.controllers` is valid).
fn text(path: &Path) -> Reading<String> {
    let s = match read_bounded(path, CGROUP_FILE_CAP) {
        Ok(s) => s,
        Err(e) => return Reading::from_io_error(&e),
    };
    let mut lines = s.lines();
    let v = lines.next().unwrap_or("").trim().to_string();
    if lines.any(|l| !l.trim().is_empty()) {
        return Reading::Error;
    }
    Reading::Known(v)
}

fn number(path: &Path) -> Reading<u64> {
    text(path).and_then(|v| Reading::parsed(digits(&v)))
}

/// `max` or a byte count.
pub fn parse_v2_limit(v: &str) -> Reading<u64> {
    if v == "max" { Reading::Unlimited } else { Reading::parsed(digits(v)) }
}

/// `cpu.max`: `"max 100000"` or `"50000 100000"`.
pub fn parse_cpu_max(v: &str) -> Option<CpuQuota> {
    let mut t = v.split_ascii_whitespace();
    let (Some(q), Some(p), None) = (t.next(), t.next(), t.next()) else { return None };
    let period_us = digits(p).filter(|p| *p > 0)?;
    let quota_us = if q == "max" { None } else { Some(digits(q)?) };
    Some(CpuQuota { quota_us, period_us })
}

/// `io.stat`: `"8:0 rbytes=1 wbytes=2 rios=3 wios=4 dbytes=0 dios=0"` per line. Unknown
/// keys are ignored; the four read/write keys are required.
pub fn parse_io_stat(s: &str) -> Option<Vec<IoStat>> {
    let mut out = Vec::new();
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        if out.len() == MAX_IO_DEVICES {
            return None;
        }
        let mut t = line.split_ascii_whitespace();
        let (maj, min) = t.next()?.split_once(':')?;
        let mut e = IoStat { major: u32::try_from(digits(maj)?).ok()?, minor: u32::try_from(digits(min)?).ok()?, ..IoStat::default() };
        let mut seen = [false; 4];
        for kv in t {
            let (k, v) = kv.split_once('=')?;
            let (i, slot) = match k {
                "rbytes" => (0, &mut e.rbytes),
                "wbytes" => (1, &mut e.wbytes),
                "rios" => (2, &mut e.rios),
                "wios" => (3, &mut e.wios),
                _ => continue,
            };
            if seen[i] {
                return None;
            }
            seen[i] = true;
            *slot = digits(v)?;
        }
        if !seen.iter().all(|s| *s) {
            return None;
        }
        out.push(e);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_v2_v1_and_hybrid() {
        let v2 = parse_membership("0::/user.slice/user-1001.slice/session-2.scope\n").unwrap();
        assert_eq!(v2.version(), Some(Version::V2));
        assert_eq!(v2.v2.as_deref(), Some("/user.slice/user-1001.slice/session-2.scope"));
        let v1 = "12:memory:/system.slice/x.service\n4:cpu,cpuacct:/system.slice/x.service\n1:name=systemd:/system.slice/x.service\n";
        let m = parse_membership(v1).unwrap();
        assert_eq!(m.version(), Some(Version::V1));
        assert_eq!(m.v1_cpu, Some(("cpu,cpuacct".into(), "/system.slice/x.service".into())));
        let hy = format!("{v1}0::/system.slice/x.service\n");
        assert_eq!(parse_membership(&hy).and_then(|m| m.version()), Some(Version::Hybrid));
        assert_eq!(parse_membership("0::/\n").map(|m| m.v2), Some(Some("/".into())), "root of a cgroup namespace");
    }

    #[test]
    fn membership_refuses_malformed_escaping_and_huge_input() {
        for bad in [
            "",
            "0::\n",
            "0::relative\n",
            "0::/a/../b\n",
            "0::/../../outside\n",
            "0::/a//b\n",
            "0::/a/./b\n",
            "1::/a\n",
            "0::/a\n0::/b\n",
            "x:memory:/a\n",
            "3:Memory:/a\n",
            "3:memory:/a\n4:memory:/b\n",
            "3:memory\n",
            "1:name=systemd:/a\n",
        ] {
            assert_eq!(parse_membership(bad), None, "{bad:?}");
        }
        let deep = format!("0::{}\n", "/a".repeat(MAX_DEPTH + 1));
        assert_eq!(parse_membership(&deep), None);
        let many = "1:name=x:/a\n".repeat(MAX_LINES) + "0::/a\n";
        assert_eq!(parse_membership(&many), None);
    }

    #[test]
    fn value_parsers() {
        assert_eq!(parse_v2_limit("max"), Reading::Unlimited);
        assert_eq!(parse_v2_limit("1073741824"), Reading::Known(1 << 30));
        for bad in ["", "-1", "1G", "max ", "99999999999999999999999"] {
            assert_eq!(parse_v2_limit(bad), Reading::Error, "{bad:?}");
        }
        assert_eq!(parse_cpu_max("max 100000"), Some(CpuQuota { quota_us: None, period_us: 100_000 }));
        assert_eq!(parse_cpu_max("max 100000").map(|q| q.millicpus()), Some(Reading::Unlimited));
        let q = parse_cpu_max("150000 100000").unwrap();
        assert_eq!(q.millicpus(), Reading::Known(1500));
        for bad in ["", "max", "max 0", "100 100 100", "-1 100000", "max -1"] {
            assert_eq!(parse_cpu_max(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn io_stat_parser() {
        let s =
            "8:0 rbytes=232983482368 wbytes=46727970816 rios=7275330 wios=1835102 dbytes=0 dios=0\n252:0 rbytes=1 wbytes=2 rios=3 wios=4\n";
        let v = parse_io_stat(s).unwrap();
        assert_eq!(v[0], IoStat { major: 8, minor: 0, rbytes: 232_983_482_368, wbytes: 46_727_970_816, rios: 7_275_330, wios: 1_835_102 });
        assert_eq!(v.len(), 2);
        assert_eq!(parse_io_stat(""), Some(vec![]));
        for bad in [
            "8:0 rbytes=1 wbytes=2 rios=3\n",
            "8 rbytes=1 wbytes=2 rios=3 wios=4\n",
            "8:0 rbytes=1 rbytes=1 wbytes=2 rios=3 wios=4\n",
            "8:0 rbytes=x wbytes=2 rios=3 wios=4\n",
            "8:0 rbytes\n",
        ] {
            assert_eq!(parse_io_stat(bad), None, "{bad:?}");
        }
        let line = "8:0 rbytes=1 wbytes=2 rios=3 wios=4\n";
        assert_eq!(parse_io_stat(&line.repeat(MAX_IO_DEVICES + 1)), None, "device count capped");
    }

    #[test]
    fn chain_is_own_first_and_excludes_the_root() {
        let c = chain(Path::new("/r"), "/a/b");
        assert_eq!(c, vec![PathBuf::from("/r/a/b"), PathBuf::from("/r/a")]);
        assert!(chain(Path::new("/r"), "/").is_empty());
    }
}
