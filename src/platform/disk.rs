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
//! - *Is space getting short?* [`Space::below`] compares the free part, as df(1) shows it, with a percentage of the
//!   configuration. That is a warning, and for jobs that write much a reason to wait. It never stops a scan or the compile of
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
}

const MIB: u64 = 1 << 20;

impl Space {
    /// Of the file system of `dir`, or of its nearest parent that exists. None: not known.
    pub fn of(dir: &Path) -> Option<Self> {
        if let Some((available, total)) = super::failure::fault_space() {
            return Some(Space { available, writable: available, total });
        }
        let s = dir.ancestors().find(|d| d.exists()).and_then(|d| rustix::fs::statvfs(d).ok())?;
        let bytes = |blocks: u64| blocks.saturating_mul(s.f_frsize);
        let writable = if rustix::process::geteuid().is_root() { s.f_bfree } else { s.f_bavail };
        let total = s.f_blocks.saturating_sub(s.f_bfree).saturating_add(s.f_bavail);
        (s.f_blocks > 0).then(|| Space { available: bytes(s.f_bavail), writable: bytes(writable), total: bytes(total) })
    }

    pub fn fits(&self, need: u64) -> bool {
        self.writable >= need
    }

    /// Less than `percent` is free; 0 = never.
    pub fn below(&self, percent: u32) -> bool {
        u128::from(self.available) * 100 < u128::from(self.total) * u128::from(percent)
    }
}

/// Why a job that needs `need` bytes below `dir` does not start, or None.
pub fn too_small(dir: &Path, need: u64) -> Option<String> {
    let s = Space::of(dir).filter(|s| !s.fits(need))?;
    let (need, free) = (need.div_ceil(MIB), s.writable / MIB);
    Some(format!("not enough free space in {}: about {need} MiB needed, {free} MiB free", dir.display()))
}

/// Says that less than `percent` of the file system of `dir` is free, or None.
pub fn low(dir: &Path, percent: u32) -> Option<String> {
    let s = Space::of(dir).filter(|s| s.below(percent))?;
    Some(format!("less than {percent} % free in {}: {} MiB of {} MiB", dir.display(), s.available / MIB, s.total.div_ceil(MIB)))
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
    fn a_level_is_a_part_of_the_file_system_and_zero_switches_it_off() {
        let s = |available, total| Space { available, writable: available, total };
        assert!(s(99, 1000).below(10) && !s(100, 1000).below(10) && !s(0, 1000).below(0));
        assert!(s(0, 1000).below(1));
        // No overflow on the largest sizes.
        assert!(!s(u64::MAX, u64::MAX).below(90) && s(u64::MAX / 100, u64::MAX).below(90));
    }

    #[test]
    fn a_job_fits_by_what_the_process_can_write() {
        let s = Space { available: 0, writable: 50, total: 1000 };
        assert!(s.fits(50) && !s.fits(51) && s.below(5));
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
