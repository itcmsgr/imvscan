// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Free space of the file system of the state: does a job fit, and is space getting short
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — free-space preflight and unit tests
// =============================================================================
//! Free space of the file system that holds the state, asked before a job writes to it.
//!
//! Two questions with different answers:
//! - *Does the job fit?* [`Space::fits`] compares what the job needs with what this process can really write; for root that
//!   includes the blocks that a file system keeps for root. A job that does not fit does not start.
//! - *Is space getting short?* [`Level`] compares what is free, as df(1) shows it, with a percentage of the
//!   configuration, bounded in bytes: 5 % of a small disk is too little for a large job, 5 % of a very large one is no shortage. That is a warning, and for jobs that write much a reason to wait. It never stops a scan or the compile of
//!   an update that fits: a full disk can be a sign of an attack.
//!
//! The answer is a preflight and no reservation: another program can fill the disk meanwhile. A write that fails later is
//! handled where it happens. A file system that does not tell its size is not judged.

use std::path::Path;

/// Bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    /// Free for every user.
    pub available: u64,
    /// Free for this process.
    pub writable: u64,
    /// Used and available together, the 100 % of df(1).
    pub total: u64,
    /// Free and existing inodes; None on a file system without a fixed number.
    pub inodes: Option<(u64, u64)>,
}

/// How much has to be free: `percent` of the file system, but at least `mib` (never more than `share` percent of the file
/// system) and at most ten times `mib`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Level {
    /// 0: no level at all.
    pub percent: u32,
    /// 0: the percentage alone.
    pub mib: u64,
    pub share: u32,
}

/// Below this part of the inodes a job warns.
const INODES_PERCENT: u128 = 5;

const MIB: u64 = 1 << 20;

impl Space {
    /// Of the file system of `dir`, or of its nearest parent that exists. None: not known.
    pub fn of(dir: &Path) -> Option<Self> {
        if let Some((available, total)) = super::failure::fault_space() {
            return Some(Space { available, writable: available, total, inodes: None });
        }
        let s = dir.ancestors().find(|d| d.exists()).and_then(|d| rustix::fs::statvfs(d).ok())?;
        let bytes = |blocks: u64| blocks.saturating_mul(s.f_frsize);
        let writable = if rustix::process::geteuid().is_root() { s.f_bfree } else { s.f_bavail };
        let total = s.f_blocks.saturating_sub(s.f_bfree).saturating_add(s.f_bavail);
        let inodes = (s.f_files > 0).then_some((s.f_favail, s.f_files));
        (s.f_blocks > 0).then(|| Space { available: bytes(s.f_bavail), writable: bytes(writable), total: bytes(total), inodes })
    }

    pub fn fits(&self, need: u64) -> bool {
        self.writable >= need
    }

    /// Few inodes are free: a new file can fail although there is space.
    fn few_inodes(&self) -> bool {
        self.inodes.is_some_and(|(free, all)| u128::from(free) * 100 < u128::from(all) * INODES_PERCENT)
    }
}

impl Level {
    pub const NEVER: Level = Level { percent: 0, mib: 0, share: 0 };
    /// A running scan ends when the free space falls below it, so that its record and report still fit.
    pub const FLOOR: Level = Level { percent: 2, mib: 256, share: 10 };

    /// Below it a job that writes much waits.
    pub fn defer(l: &crate::config::LimitsCfg) -> Self {
        Level { percent: l.disk_defer_percent, mib: l.disk_defer_mib, share: 10 }
    }

    /// Below it a job warns.
    pub fn warn(l: &crate::config::LimitsCfg) -> Self {
        Level { percent: l.disk_warn_percent, mib: l.disk_warn_mib, share: 20 }
    }

    /// The bytes that have to be free on a file system of `total` bytes, and which part of the rule decided.
    fn of(&self, total: u64) -> (u64, String) {
        let part = |percent: u32| u64::try_from((u128::from(total) * u128::from(percent)).div_ceil(100)).unwrap_or(u64::MAX);
        let (wanted, percent) = (part(self.percent), format!("{} % of the file system", self.percent));
        if self.percent == 0 || self.mib == 0 {
            return (wanted, percent);
        }
        let least = self.mib.saturating_mul(MIB).min(part(self.share));
        let most = self.mib.saturating_mul(10 * MIB);
        if wanted > most {
            (most, "the upper bound for a large file system".into())
        } else if wanted < least {
            (least, "the lower bound for a small file system".into())
        } else {
            (wanted, percent)
        }
    }

    fn reached(&self, s: &Space) -> bool {
        s.available < self.of(s.total).0
    }
}

/// Tenths of a GiB, or MiB below one GiB; rounded down.
fn size(bytes: u64) -> String {
    if bytes < 1 << 30 {
        return format!("{} MiB", bytes / MIB);
    }
    let tenths = (u128::from(bytes) * 10) >> 30;
    format!("{}.{} GiB", tenths / 10, tenths % 10)
}

/// Why a job that needs `need` bytes below `dir` does not start, or None.
pub fn too_small(dir: &Path, need: u64) -> Option<String> {
    let s = Space::of(dir).filter(|s| !s.fits(need))?;
    let (need, free) = (need.div_ceil(MIB), s.writable / MIB);
    Some(format!("not enough free space in {}: about {need} MiB needed, {free} MiB free", dir.display()))
}

/// Says that less than `level` is free in the file system of `dir`, or None.
pub fn low(dir: &Path, level: Level) -> Option<String> {
    let s = Space::of(dir).filter(|s| level.reached(s))?;
    let (bytes, why) = level.of(s.total);
    Some(format!("only {} of {} free in {}, less than {} ({why})", size(s.available), size(s.total), dir.display(), size(bytes)))
}

/// Says that the file system of `dir` has room for few more files, or None.
pub fn few_inodes(dir: &Path) -> Option<String> {
    let (free, all) = Space::of(dir).filter(Space::few_inodes)?.inodes?;
    Some(format!("the file system of {} can hold only {free} more files (inodes), of {all}", dir.display()))
}

/// Size of the regular files directly in `dir`; what cannot be read counts as nothing.
pub fn size_of_files(dir: &Path) -> u64 {
    super::regular_entries(dir).into_iter().flatten().filter_map(|p| Some(std::fs::symlink_metadata(p).ok()?.len())).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    #[test]
    fn a_level_is_a_part_of_the_file_system_with_bounds_and_zero_switches_it_off() {
        let s = |available, total| Space { available, writable: available, total, inodes: None };
        let percent = |percent| Level { percent, ..Level::NEVER };
        assert!(percent(10).reached(&s(99, 1000)) && !percent(10).reached(&s(100, 1000)) && percent(1).reached(&s(0, 1000)));
        let c = crate::config::Config::default().limits;
        let (defer, warn) = (Level::defer(&c), Level::warn(&c));
        for l in [Level::NEVER, Level { percent: 0, ..defer }] {
            assert!(!l.reached(&s(0, 1000)));
        }
        // Size of the file system, then the two levels, in MiB: OD-R15, values approved on 2026-12-26.
        for (gib, wait, tell) in
            [(8, 819, 1638), (20, 2048, 4096), (40, 2048, 4096), (100, 5120, 10_240), (1024, 20_480, 40_960), (10_240, 20_480, 40_960)]
        {
            assert_eq!((defer.of(gib << 30).0 / MIB, warn.of(gib << 30).0 / MIB), (wait, tell), "{gib} GiB");
        }
        // No overflow on the largest sizes.
        assert!(!percent(90).reached(&s(u64::MAX, u64::MAX)) && percent(90).reached(&s(u64::MAX / 100, u64::MAX)));
        let most = Level { percent: 90, mib: u64::MAX, share: 90 };
        assert!(!most.reached(&s(u64::MAX, u64::MAX)) && most.reached(&s(0, u64::MAX)));
    }

    #[test]
    fn a_small_size_is_told_in_mib() {
        assert_eq!([size(0), size((1 << 30) - 1), size(1 << 30), size(u64::MAX)], ["0 MiB", "1023 MiB", "1.0 GiB", "17179869183.9 GiB"]);
    }

    #[test]
    fn few_free_inodes_are_told_and_a_file_system_without_a_number_is_not_judged() {
        let s = |inodes| Space { available: 1, writable: 1, total: 1, inodes };
        assert!(s(Some((49, 1000))).few_inodes() && !s(Some((50, 1000))).few_inodes() && !s(None).few_inodes());
        assert!(!s(Some((u64::MAX, u64::MAX))).few_inodes());
    }

    #[test]
    fn a_job_fits_by_what_the_process_can_write() {
        let s = Space { available: 0, writable: 50, total: 1000, inodes: None };
        assert!(s.fits(50) && !s.fits(51));
    }

    #[test]
    fn a_directory_that_does_not_exist_yet_has_the_space_of_its_parent() {
        let dir = PrivateDir::new("disk");
        assert_eq!(Space::of(&dir.join("none/a/b")).map(|s| s.total), Space::of(&dir).map(|s| s.total));
        assert!(Space::of(&dir).is_some_and(|s| s.total > 0 && s.available <= s.total));
        assert_eq!(too_small(&dir, 0), None);
        assert!(too_small(&dir, u64::MAX).is_some_and(|t| t.starts_with("not enough free space in ")));
    }
}
