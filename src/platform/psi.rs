// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Pressure stall information probe: bounded read and strict parse of /proc/pressure and cgroup pressure files
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — pressure parser, bounds and fixture tests
// =============================================================================
//! Pressure stall information (PSI). Host files: `/proc/pressure/{cpu,memory,io}`; the
//! same format is used by the cgroup v2 files `cpu.pressure`, `memory.pressure` and
//! `io.pressure`.
//!
//! Format (one line each, `full` absent for CPU before Linux 5.13):
//! `some avg10=0.12 avg60=0.00 avg300=0.00 total=1234`.
//!
//! Averages are kept in hundredths of a percent (0..=10000), parsed as fixed point (no
//! floating point). A missing file (kernel without PSI) or `EOPNOTSUPP` (PSI disabled at
//! boot) is `Unsupported`; an unreadable, oversized or malformed file is `Error`.

use std::path::Path;

use super::read_bounded;
use super::reading::Reading;

/// Byte cap for one pressure file (real size about 120 bytes).
pub const PSI_CAP: usize = 4096;

/// Upper bound of an average: 100.00 % in hundredths.
const MAX_AVG: u32 = 10_000;

/// One `some` or `full` line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct PsiLine {
    /// 10 s average, hundredths of a percent.
    pub avg10: u32,
    /// 60 s average, hundredths of a percent.
    pub avg60: u32,
    /// 300 s average, hundredths of a percent.
    pub avg300: u32,
    /// Cumulative stall time, microseconds.
    pub total_us: u64,
}

/// One pressure file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Psi {
    pub some: PsiLine,
    /// Absent for CPU on kernels before 5.13 (the kernel defines no host-level CPU `full`).
    pub full: Option<PsiLine>,
}

/// The resource a host pressure file describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    Cpu,
    Memory,
    Io,
}

impl Resource {
    pub fn file_name(self) -> &'static str {
        match self {
            Resource::Cpu => "cpu",
            Resource::Memory => "memory",
            Resource::Io => "io",
        }
    }
}

/// Host pressure for `r` under `proc_root` (normally `/proc`).
pub fn read_host(proc_root: &Path, r: Resource) -> Reading<Psi> {
    read_file(&proc_root.join("pressure").join(r.file_name()))
}

/// Any pressure file (host or cgroup v2).
pub fn read_file(path: &Path) -> Reading<Psi> {
    match read_bounded(path, PSI_CAP) {
        Ok(s) => Reading::parsed(parse(&s)),
        Err(e) => Reading::from_io_error(&e),
    }
}

/// Parse a pressure file. `some` is required; `full` is optional; any other line, a
/// repeated line or a malformed value makes the whole file unavailable.
pub fn parse(s: &str) -> Option<Psi> {
    let (mut some, mut full) = (None, None);
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        let mut tok = line.split_ascii_whitespace();
        let slot = match tok.next()? {
            "some" => &mut some,
            "full" => &mut full,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(parse_line(tok)?);
    }
    Some(Psi { some: some?, full })
}

fn parse_line<'a>(tok: impl Iterator<Item = &'a str>) -> Option<PsiLine> {
    let (mut a10, mut a60, mut a300, mut total) = (None, None, None, None);
    for t in tok {
        let (k, v) = t.split_once('=')?;
        let slot_avg = match k {
            "avg10" => &mut a10,
            "avg60" => &mut a60,
            "avg300" => &mut a300,
            "total" => {
                if total.is_some() {
                    return None;
                }
                total = Some(parse_u64(v)?);
                continue;
            }
            // Unknown keys are tolerated (forward compatibility); known ones are required.
            _ => continue,
        };
        if slot_avg.is_some() {
            return None;
        }
        *slot_avg = Some(parse_hundredths(v)?);
    }
    Some(PsiLine { avg10: a10?, avg60: a60?, avg300: a300?, total_us: total? })
}

/// `"12.34"` → 1234. The kernel prints `%lu.%02lu`; exactly two fraction digits, at most
/// 100.00.
fn parse_hundredths(v: &str) -> Option<u32> {
    let (int, frac) = v.split_once('.')?;
    if int.is_empty() || int.len() > 3 || frac.len() != 2 {
        return None;
    }
    let i: u32 = digits(int)?.try_into().ok()?;
    let f: u32 = digits(frac)?.try_into().ok()?;
    let x = i.checked_mul(100)?.checked_add(f)?;
    (x <= MAX_AVG).then_some(x)
}

fn parse_u64(v: &str) -> Option<u64> {
    digits(v)
}

/// ASCII decimal digits only (no sign, no space), at most 20 of them, overflow = `None`.
pub(crate) fn digits(v: &str) -> Option<u64> {
    if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    const IO: &str = "some avg10=1.50 avg60=0.25 avg300=0.33 total=1281003578\nfull avg10=0.00 avg60=0.00 avg300=0.29 total=1230990330\n";

    #[test]
    fn parses_some_and_full_in_hundredths() {
        let p = parse(IO);
        assert_eq!(
            p,
            Some(Psi {
                some: PsiLine { avg10: 150, avg60: 25, avg300: 33, total_us: 1_281_003_578 },
                full: Some(PsiLine { avg10: 0, avg60: 0, avg300: 29, total_us: 1_230_990_330 }),
            })
        );
        assert_eq!(parse("some avg10=100.00 avg60=0.00 avg300=0.00 total=0\n").map(|p| p.some.avg10), Some(10_000));
    }

    #[test]
    fn cpu_without_full_line_is_valid() {
        let p = parse("some avg10=0.00 avg60=0.00 avg300=0.03 total=1110453704\n");
        assert_eq!(p.map(|p| p.full), Some(None));
    }

    #[test]
    fn unknown_keys_are_tolerated() {
        assert!(parse("some avg10=0.00 avg60=0.00 avg300=0.00 total=1 avg900=0.00\n").is_some());
    }

    #[test]
    fn malformed_and_truncated_input_is_unavailable() {
        for bad in [
            "",
            "\n",
            "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            "some avg10=0.00 avg60=0.00 avg300=0.00\n",
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=\n",
            "some avg10=0.0 avg60=0.00 avg300=0.00 total=0\n",
            "some avg10=-1.00 avg60=0.00 avg300=0.00 total=0\n",
            "some avg10=100.01 avg60=0.00 avg300=0.00 total=0\n",
            "some avg10=1e3.00 avg60=0.00 avg300=0.00 total=0\n",
            "some avg10=0.00 avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nsome avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=99999999999999999999999\n",
            "some avg10 avg60=0.00 avg300=0.00 total=0\n",
            "other avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            "some avg10=0.00 avg60=0.00 av",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn huge_input_is_refused_by_the_read_cap() {
        let base = PrivateDir::new("psi");
        std::fs::create_dir_all(base.join("pressure")).unwrap();
        let mut huge = String::from(IO);
        huge.push_str(&" ".repeat(PSI_CAP));
        std::fs::write(base.join("pressure/io"), huge).unwrap();
        std::fs::write(base.join("pressure/memory"), IO).unwrap();
        assert_eq!(read_host(&base, Resource::Io), Reading::Error, "oversized: error, never truncated");
        assert!(read_host(&base, Resource::Memory).is_known());
        assert_eq!(read_host(&base, Resource::Cpu), Reading::Unsupported, "no file: kernel without PSI");
        std::fs::write(base.join("pressure/cpu"), "some avg10=x\n").unwrap();
        assert_eq!(read_host(&base, Resource::Cpu), Reading::Error, "malformed: error");
    }
}
