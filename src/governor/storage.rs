// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Storage budget accounting per physical disk: pool budgets derived from their member disks, so overlapping pools never count a shared disk twice
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — per-disk budget accounting, pool derivation and overlap tests
// =============================================================================
//! Storage budgets are accounted per physical disk (docs/design/contracts/BUDGET.md §4.1).
//!
//! A device group is one disk or a pool of several (LVM, md RAID, dm stacked on more than
//! one disk). Two pools may share disks. Budgets therefore never live on the group: each
//! physical disk has one account, and a group's budget is derived from its members.
//! Because the layout inside a pool (mirror, stripe, linear) is not known, a commitment
//! through a group is charged in full to every member disk, and a group's available budget
//! is the smallest available budget among its members. A shared disk is counted once, so
//! two overlapping pools can never commit more than the shared disk has.
//!
//! The units are the caller's (a read rate, in-flight reads). A disk whose capacity is not
//! `Known` makes every group containing it not `Known`: nothing can be committed through it.

use std::collections::{BTreeMap, BTreeSet};

use super::telemetry::Reading;

/// A physical disk, `(major, minor)` of the whole disk.
pub type DiskId = (u32, u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Account {
    capacity: Reading<u64>,
    committed: u64,
}

/// Per-disk budget accounts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskBudgets {
    disks: BTreeMap<DiskId, Account>,
}

/// Why a commitment was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitRefusal {
    /// The group has less available than requested (the available amount).
    Insufficient(u64),
    /// A member's capacity is not known (its state), or the group has no member.
    NotKnown(Reading<u64>),
}

fn members(group: &[DiskId]) -> BTreeSet<DiskId> {
    group.iter().copied().collect()
}

impl DiskBudgets {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the capacity of one disk (kept commitments stay).
    pub fn set_capacity(&mut self, disk: DiskId, capacity: Reading<u64>) {
        self.disks.entry(disk).and_modify(|a| a.capacity = capacity).or_insert(Account { capacity, committed: 0 });
    }

    fn disk_available(&self, d: DiskId) -> Reading<u64> {
        match self.disks.get(&d) {
            None => Reading::Unknown,
            Some(a) => a.capacity.map(|c| c.saturating_sub(a.committed)),
        }
    }

    /// Available budget of a group: the smallest available among its member disks.
    pub fn available(&self, group: &[DiskId]) -> Reading<u64> {
        let m = members(group);
        if m.is_empty() {
            return Reading::Unknown;
        }
        m.into_iter().fold(Reading::Unlimited, |acc, d| acc.min_limit(self.disk_available(d)))
    }

    /// Commit `n` through a group: every member disk (each once) is charged `n`.
    pub fn commit(&mut self, group: &[DiskId], n: u64) -> Result<(), CommitRefusal> {
        match self.available(group) {
            Reading::Known(a) if a >= n => {}
            Reading::Known(a) => return Err(CommitRefusal::Insufficient(a)),
            other => return Err(CommitRefusal::NotKnown(other)),
        }
        for d in members(group) {
            if let Some(a) = self.disks.get_mut(&d) {
                a.committed = a.committed.saturating_add(n);
            }
        }
        Ok(())
    }

    /// Release `n` committed through a group.
    pub fn release(&mut self, group: &[DiskId], n: u64) {
        for d in members(group) {
            if let Some(a) = self.disks.get_mut(&d) {
                a.committed = a.committed.saturating_sub(n);
            }
        }
    }

    /// Total available over all disks, each physical disk counted once.
    pub fn total_available(&self) -> Reading<u64> {
        self.disks.keys().fold(Reading::Known(0), |acc, d| acc.zip_with(self.disk_available(*d), |a, b| a.saturating_add(b)))
    }
}

/// Whether two device groups share a physical disk.
pub fn overlap(a: &[DiskId], b: &[DiskId]) -> bool {
    let a = members(a);
    b.iter().any(|d| a.contains(d))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: DiskId = (8, 0);
    const B: DiskId = (8, 16);
    const C: DiskId = (8, 32);

    fn three(cap: u64) -> DiskBudgets {
        let mut b = DiskBudgets::new();
        for d in [A, B, C] {
            b.set_capacity(d, Reading::Known(cap));
        }
        b
    }

    #[test]
    fn overlapping_pools_count_a_shared_disk_once() {
        let mut b = three(100);
        let p1 = [A, B];
        let p2 = [B, C];
        assert!(overlap(&p1, &p2) && !overlap(&[A], &[C]));
        assert_eq!(b.available(&p1), Reading::Known(100), "a pool is bounded by its members");
        assert_eq!(b.total_available(), Reading::Known(300), "three disks, the shared one once (not 2 x 200)");
        assert_eq!(b.commit(&p1, 60), Ok(()));
        assert_eq!(b.available(&p2), Reading::Known(40), "the commitment through p1 used the shared disk");
        assert_eq!(b.commit(&p2, 60), Err(CommitRefusal::Insufficient(40)), "the shared disk is never over-committed");
        assert_eq!(b.commit(&p2, 40), Ok(()));
        assert_eq!(b.available(&[C]), Reading::Known(60));
        assert_eq!(b.total_available(), Reading::Known(100), "A 40, B 0, C 60");
        b.release(&p1, 60);
        b.release(&p2, 40);
        assert_eq!(b.total_available(), Reading::Known(300));
    }

    #[test]
    fn a_disk_listed_twice_is_charged_once() {
        let mut b = three(100);
        assert_eq!(b.commit(&[A, A, B], 30), Ok(()));
        assert_eq!(b.available(&[A]), Reading::Known(70));
        assert_eq!(b.total_available(), Reading::Known(70 + 70 + 100));
    }

    #[test]
    fn a_member_without_known_capacity_blocks_the_group() {
        for st in [Reading::Unknown, Reading::Unsupported, Reading::Error] {
            let mut b = three(100);
            b.set_capacity(B, st);
            assert_eq!(b.available(&[A, B]), st, "never the other member's budget");
            assert_eq!(b.commit(&[A, B], 1), Err(CommitRefusal::NotKnown(st)));
            assert_eq!(b.available(&[A]), Reading::Known(100), "a group without the disk is unaffected");
            assert_eq!(b.total_available(), st);
        }
        let b = three(100);
        assert_eq!(b.available(&[(9, 9)]), Reading::Unknown, "a disk never measured");
        assert_eq!(b.available(&[]), Reading::Unknown);
    }
}
