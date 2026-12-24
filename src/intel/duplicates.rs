// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Exact duplicate files of one scan: size groups, staged digest comparison, group decisions and the report-only result block
// Implements: SEC-001, SEC-006
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — duplicate grouping, evidence rules and unit tests
// =============================================================================
//! Exact duplicate files among the files of one scan (`scan --duplicates`), report only.
//!
//! The engine records one small [`Seen`] per regular file while it scans. When every file has
//! been scanned, [`Plan`] decides which files still have to be read, and the engine's worker
//! pool performs those reads through the scan's reader:
//!
//! 1. files are grouped by size; a group needs at least two distinct inodes;
//! 2. members larger than twice [`PARTIAL_EDGE`] get a **partial digest**: SHA-256 over the size
//!    and the first and last 64 KiB. Different partial digests prove different files. Equal
//!    ones prove nothing;
//! 3. members that are still not told apart get a **full SHA-256**. Only equal full digests
//!    confirm a duplicate;
//! 4. every confirmed member is checked once more against the identity seen at discovery.
//!
//! A file the scan read completely needs no read here: its digests are taken from the bytes
//! already in memory. Digests stored by an earlier scan are not used.
//!
//! What could not be compared (unreadable, changed, cancelled, over the sparse-hole budget)
//! leaves its size group **unresolved**, listed with the cause and the bytes left to verify.
//! Paths of one inode (hardlinks) are one physical copy.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::filesystem::reader::{HashWant, PARTIAL_EDGE, ReadControl, candidate_at, read_candidate_with, read_partial, still_identical};
use crate::filesystem::{Identity, Storage};
use crate::intel::sites::{Rule, Sites};
use crate::model::{DetectionStatus, FileEntry, FileResult, Reason, hex};

/// Digest that confirms duplicates.
pub const ALGORITHM: &str = "sha256";

/// Up to this size a file is hashed completely: its two ends are the whole file.
pub const PARTIAL_SKIP_MAX: u64 = 2 * PARTIAL_EDGE as u64;

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Smaller files are not compared. Empty files never are.
    pub min_size: u64,
}

impl Options {
    pub fn wants(&self, size: u64) -> bool {
        size >= self.min_size.max(1)
    }
}

/// Why a member could not be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    ChangedDuringScan,
    PermissionDenied,
    IoError,
    SparseHoleBudget,
    /// The scan was cancelled before this member was compared.
    Interrupted,
    /// The time budget passed before this member was compared.
    Deadline,
    /// Readable, but not read: every member it could equal is itself unresolved.
    PeerUnresolved,
}

impl Cause {
    /// The cause for a failed read; `stopped` is the cause of a cooperative stop.
    pub(crate) fn of(reasons: &[Reason], stopped: Cause) -> Option<Cause> {
        let has = |r: &Reason| reasons.contains(r);
        if has(&Reason::ChangedDuringScan) {
            Some(Cause::ChangedDuringScan)
        } else if has(&Reason::PermissionDenied) {
            Some(Cause::PermissionDenied)
        } else if reasons.iter().any(|r| matches!(r, Reason::IoError(_))) {
            Some(Cause::IoError)
        } else if has(&Reason::SparseHoleBudget) {
            Some(Cause::SparseHoleBudget)
        } else if has(&Reason::HashIncomplete) {
            Some(stopped)
        } else {
            None
        }
    }
}

/// Digests the malware scan of a file left behind, at no read cost.
#[derive(Debug, Clone, Copy, Default)]
pub struct Evidence {
    pub full: Option<[u8; 32]>,
    pub partial: Option<PartialDigest>,
}

/// The first 16 bytes of a partial digest. It is only ever used to prove two files
/// different, and a difference in a truncated digest proves that just as well.
pub type PartialDigest = [u8; 16];

fn truncate(d: [u8; 32]) -> PartialDigest {
    let mut p = [0; 16];
    p.copy_from_slice(&d[..16]);
    p
}

impl Evidence {
    /// From the complete content of a file (`full`: its SHA-256 if the scan computed it).
    pub fn of_content(content: &[u8], full: Option<[u8; 32]>) -> Self {
        use crate::filesystem::reader::{partial_digest, sha256};
        let n = content.len();
        let partial = (n as u64 > PARTIAL_SKIP_MAX)
            .then(|| truncate(partial_digest(n as u64, &content[..PARTIAL_EDGE], &content[n - PARTIAL_EDGE..])));
        Evidence { full: Some(full.unwrap_or_else(|| sha256(content))), partial }
    }
}

/// One regular file of the scan. Everything this feature keeps per file.
#[derive(Debug, Clone)]
pub struct Seen {
    ident: Identity,
    storage: Storage,
    /// Index of the file's result (its path is not copied).
    file: u32,
    full: Option<[u8; 32]>,
    partial: Option<PartialDigest>,
    failed: Option<Cause>,
    may_share_extents: bool,
}

impl Seen {
    pub fn new(ident: Identity, storage: Storage, evidence: Evidence, r: &FileResult, may_share_extents: bool) -> Self {
        // A stopped or over-budget hash of the malware scan is not final here: the file is
        // read again, under the same limits, only if it turns out to be a candidate.
        let failed = Cause::of(&r.reasons, Cause::Interrupted)
            .filter(|c| matches!(c, Cause::ChangedDuringScan | Cause::PermissionDenied | Cause::IoError));
        let e = if failed.is_some() { Evidence::default() } else { evidence };
        Seen { ident, storage, file: 0, full: e.full, partial: e.partial, failed, may_share_extents }
    }

    /// Attach the index of the file's result.
    pub fn at(mut self, file: usize) -> Self {
        self.file = u32::try_from(file).expect("more than 2^32 files in one scan");
        self
    }

    fn inode(&self) -> (u32, u32, u64) {
        (self.ident.dev_major, self.ident.dev_minor, self.ident.ino)
    }

    fn allocated(&self) -> u64 {
        self.storage.blocks.saturating_mul(512)
    }

    /// Hardlinks of the inode beyond the `paths` that were scanned.
    fn links_elsewhere(&self, paths: usize) -> u64 {
        u64::from(self.storage.nlink).saturating_sub(paths as u64)
    }

    fn sparse(&self) -> bool {
        self.allocated() < self.ident.size
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Partial,
    Full,
    /// No content read: is the file still the one that was discovered?
    Recheck,
}

/// One read for the worker pool.
#[derive(Debug)]
pub struct Task {
    slot: usize,
    stage: Stage,
    path: PathBuf,
    ident: Identity,
    storage: Storage,
}

#[derive(Debug)]
pub struct Done {
    slot: usize,
    stage: Stage,
    result: Result<Option<[u8; 32]>, Cause>,
    bytes_read: u64,
}

impl Done {
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
}

impl Task {
    /// The answer for a task that was not performed.
    pub fn failed(&self, cause: Cause) -> Done {
        Done { slot: self.slot, stage: self.stage, result: Err(cause), bytes_read: 0 }
    }

    /// Perform the read, through the scan's reader and under its limits (`ctl`).
    pub fn perform(&self, ctl: &ReadControl<'_>, body: &mut Vec<u8>) -> Done {
        // A time limit names itself in the reasons; any other stop is the caller's.
        let stopped = |r: &[Reason]| {
            let limit = r.iter().any(|r| matches!(r, Reason::DeadlineReached | Reason::StalledTimeout));
            if limit { Cause::Deadline } else { Cause::Interrupted }
        };
        let failed = |(r, n): (Reason, u64)| {
            let r = [r];
            (Err(Cause::of(&r, stopped(&r)).unwrap_or(Cause::IoError)), n)
        };
        let (result, bytes_read) = match candidate_at(&self.path, self.ident, self.storage) {
            Err(r) => failed((r, 0)),
            Ok(c) => match self.stage {
                Stage::Partial => read_partial(&c).map(|(d, n)| (Ok(Some(d)), n)).unwrap_or_else(failed),
                Stage::Recheck => still_identical(&c).map(|()| (Ok(None), 0)).unwrap_or_else(|r| failed((r, 0))),
                Stage::Full => {
                    let want = |_| HashWant { sha256: true, ..HashWant::default() };
                    match read_candidate_with(&c, 0, want, body, ctl) {
                        Err(e) => failed(e),
                        Ok(o) => (
                            match Cause::of(&o.reasons, stopped(&o.reasons)) {
                                Some(cause) => Err(cause),
                                None => o.digests.sha256.map(Some).ok_or(Cause::IoError),
                            },
                            o.bytes_read,
                        ),
                    }
                }
            },
        };
        Done { slot: self.slot, stage: self.stage, result, bytes_read }
    }
}

/// One inode of a candidate size group: a run of [`Seen`] with the same identity. The first
/// element of the run carries the evidence.
#[derive(Debug, Clone, Copy)]
struct Inode {
    first: usize,
    len: usize,
}

/// The candidates of one scan and what is known about them.
#[cfg_attr(test, derive(Clone))]
pub struct Plan {
    opts: Options,
    seen: Vec<Seen>,
    /// Every inode with two or more paths, or in a candidate size group, sorted by size.
    inodes: Vec<Inode>,
    /// Candidate size groups: ranges of `inodes`.
    groups: Vec<std::ops::Range<usize>>,
    files_empty: u64,
    files_below_min_size: u64,
    not_examined: u64,
    reads: Reads,
}

/// What the comparison read in addition to the malware scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Reads {
    /// Candidate inodes whose full digest came from the bytes the malware scan had read.
    pub digests_from_scan: u64,
    pub partial_reads: u64,
    pub partial_bytes: u64,
    pub full_reads: u64,
    pub full_bytes: u64,
}

impl Plan {
    pub fn new(mut seen: Vec<Seen>, opts: Options) -> Self {
        let (mut files_empty, mut files_below_min_size, mut not_examined) = (0, 0, 0);
        seen.retain(|s| {
            let keep = opts.wants(s.ident.size);
            if !keep {
                *(if s.ident.size == 0 { &mut files_empty } else { &mut files_below_min_size }) += 1;
                // Its size at discovery is no longer known to be its size.
                not_examined += u64::from(s.failed == Some(Cause::ChangedDuringScan));
            }
            keep
        });
        seen.sort_unstable_by_key(|s| (s.ident.size, s.inode(), s.file));
        let mut inodes = Vec::new();
        let mut groups = Vec::new();
        let mut i = 0;
        while i < seen.len() {
            let size = seen[i].ident.size;
            let start = inodes.len();
            while i < seen.len() && seen[i].ident.size == size {
                let len = seen[i..].iter().take_while(|s| s.ident.size == size && s.inode() == seen[i].inode()).count();
                merge(&mut seen[i..i + len]);
                inodes.push(Inode { first: i, len });
                i += len;
            }
            if inodes.len() - start >= 2 {
                groups.push(start..inodes.len());
            } else {
                let only = inodes[start];
                not_examined += u64::from(seen[only.first].failed == Some(Cause::ChangedDuringScan));
                if only.len < 2 {
                    inodes.pop();
                }
            }
        }
        let mut p = Plan { opts, seen, inodes, groups, files_empty, files_below_min_size, not_examined, reads: Reads::default() };
        p.reads.digests_from_scan = p.members().filter(|s| s.full.is_some()).count() as u64;
        p
    }

    fn members(&self) -> impl Iterator<Item = &Seen> {
        self.groups.iter().flat_map(|g| &self.inodes[g.clone()]).map(|c| &self.seen[c.first])
    }

    /// The members of `g` without a full digest that may still equal another member.
    /// `live`: count only members that can still be read, both as candidates and as peers.
    fn undecided(&self, g: &[Inode], live: bool) -> Vec<usize> {
        let mut any = 0u64;
        let mut unknown = 0u64;
        let mut same: HashMap<PartialDigest, u64> = HashMap::new();
        let considered = || g.iter().map(|c| (c.first, &self.seen[c.first])).filter(|(_, s)| !(live && s.failed.is_some()));
        for (_, s) in considered() {
            any += 1;
            match s.partial {
                Some(p) => *same.entry(p).or_default() += 1,
                None => unknown += 1,
            }
        }
        considered()
            .filter(|(_, s)| s.full.is_none())
            .filter(|(_, s)| match s.partial {
                Some(p) => same[&p] - 1 + unknown > 0,
                None => any > 1,
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Members of `g` with equal full digests, at least two inodes each.
    fn equal(&self, g: &[Inode]) -> Vec<Vec<Inode>> {
        let mut by: HashMap<[u8; 32], Vec<Inode>> = HashMap::new();
        for c in g {
            let s = &self.seen[c.first];
            if let (Some(d), None) = (s.full, s.failed) {
                by.entry(d).or_default().push(*c);
            }
        }
        by.into_values().filter(|v| v.len() >= 2).collect()
    }

    /// The inodes `stage` has to read. Call it after the previous stage's results were applied.
    pub fn slots(&self, stage: Stage) -> Vec<usize> {
        let mut out = Vec::new();
        for g in self.groups.iter().map(|g| &self.inodes[g.clone()]) {
            match stage {
                Stage::Partial => {
                    if self.seen[g[0].first].ident.size > PARTIAL_SKIP_MAX && !self.undecided(g, true).is_empty() {
                        out.extend(g.iter().map(|c| c.first).filter(|i| self.seen[*i].partial.is_none() && self.seen[*i].failed.is_none()));
                    }
                }
                Stage::Full => out.extend(self.undecided(g, true)),
                Stage::Recheck => out.extend(self.equal(g).iter().flatten().map(|c| c.first)),
            }
        }
        out
    }

    /// The task for `slot` (one of [`Plan::slots`]); `files` are the results the scan produced.
    pub fn task(&self, slot: usize, stage: Stage, files: &[FileEntry]) -> Task {
        let s = &self.seen[slot];
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(&files[s.file as usize].path_bytes));
        Task { slot, stage, path, ident: s.ident, storage: s.storage }
    }

    pub fn apply(&mut self, d: Done) {
        let s = &mut self.seen[d.slot];
        let performed = d.bytes_read > 0 || d.result.is_ok();
        match d.stage {
            Stage::Partial => {
                self.reads.partial_reads += u64::from(performed);
                self.reads.partial_bytes += d.bytes_read;
            }
            Stage::Full => {
                self.reads.full_reads += u64::from(performed);
                self.reads.full_bytes += d.bytes_read;
            }
            Stage::Recheck => {}
        }
        match (d.result, d.stage) {
            (Ok(Some(x)), Stage::Partial) => s.partial = Some(truncate(x)),
            (Ok(Some(x)), Stage::Full) => s.full = Some(x),
            (Ok(_), _) => {}
            // Not read in time: what was proven before still holds.
            (Err(c @ (Cause::Interrupted | Cause::Deadline)), _) => {
                if s.full.is_none() {
                    s.failed = Some(c);
                }
            }
            (Err(c), _) => {
                s.failed = Some(c);
                s.full = None;
                s.partial = s.partial.filter(|_| c != Cause::ChangedDuringScan);
            }
        }
    }

    /// Objects that discovery could not describe at all: no size is known.
    pub fn undiscovered(&mut self, objects: u64) {
        self.not_examined += objects;
    }

    /// Decide every size group. `interrupted`: the scan did not reach every file.
    pub fn finish(self, files: &[FileEntry], roots: &[PathBuf], interrupted: bool) -> DuplicateReport {
        self.finish_listing((files, roots), interrupted, LISTED)
    }

    /// Every number covers all files. Only what `limits` allows becomes text: a tree with
    /// hundreds of thousands of copies must not cost their paths in memory and in the report.
    fn finish_listing(self, (files, roots): (&[FileEntry], &[PathBuf]), interrupted: bool, limits: Limits) -> DuplicateReport {
        let path = |s: &Seen| -> &[u8] { &files[s.file as usize].path_bytes };
        let run = |c: &Inode| &self.seen[c.first..c.first + c.len];
        let paths = |c: &Inode| {
            let mut v: Vec<&[u8]> = run(c).iter().map(path).collect();
            v.sort_unstable();
            // One path reached through two overlapping roots is not a hardlink.
            v.dedup();
            v
        };
        let first_path = |c: &Inode| run(c).iter().map(path).min().unwrap_or_default();
        let places = Sites::new(files, roots);
        // The sites of a group with the number of its copies there. A copy with hardlinks in two sites is in both.
        let sites = |e: &[Inode]| {
            let mut m: BTreeMap<(&[u8], Rule), u64> = BTreeMap::new();
            for c in e {
                let of_copy: BTreeSet<_> = run(c).iter().map(|s| places.of(path(s))).collect();
                for s in of_copy {
                    *m.entry(s).or_default() += 1;
                }
            }
            m
        };
        let copies_with = |e: &[Inode], status: DetectionStatus| {
            e.iter().filter(|c| run(c).iter().any(|s| files[s.file as usize].status == status)).count() as u64
        };
        let mut size_groups = SizeGroups { examined: self.groups.len() as u64, ..Default::default() };
        let (mut equal_groups, mut open_groups) = (Vec::new(), Vec::new());
        for g in self.groups.iter().map(|g| &self.inodes[g.clone()]) {
            let equal = self.equal(g);
            let mut open = self.undecided(g, false);
            if !open.is_empty() {
                size_groups.unresolved += 1;
                open.sort_unstable_by_key(|i| path(&self.seen[*i]));
                open_groups.push((self.seen[g[0].first].ident.size, g.len() as u64, open));
            } else if equal.is_empty() {
                size_groups.distinct += 1;
            } else {
                size_groups.confirmed += 1;
            }
            for mut e in equal {
                e.sort_unstable_by_key(first_path);
                let space = recoverable(e.iter().map(|c| (&self.seen[c.first], paths(c).len())));
                let review = [DetectionStatus::Detected, DetectionStatus::Suspicious].map(|s| copies_with(&e, s));
                equal_groups.push(Equal { space, review, sites: sites(&e).len() as u64, copies: e });
            }
        }
        let size = |e: &[Inode]| self.seen[e[0].first].ident.size;
        equal_groups.sort_by(|a, b| {
            let copied = |e: &[Inode]| size(e).saturating_mul(e.len() as u64 - 1);
            (b.to_review().cmp(&a.to_review()))
                .then_with(|| b.space.cmp(&a.space))
                .then_with(|| copied(&b.copies).cmp(&copied(&a.copies)))
                .then_with(|| first_path(&a.copies[0]).cmp(first_path(&b.copies[0])))
        });
        let to_verify = |(size, _, open): &(u64, u64, Vec<usize>)| size.saturating_mul(open.len() as u64);
        open_groups.sort_by(|a, b| {
            let first = |g: &(u64, u64, Vec<usize>)| path(&self.seen[g.2[0]]);
            to_verify(b).cmp(&to_verify(a)).then_with(|| first(a).cmp(first(b)))
        });
        let mut linked: Vec<&Inode> = self.inodes.iter().filter(|c| paths(c).len() >= 2).collect();
        linked.sort_unstable_by_key(|c| first_path(c));

        let mut room = Room::new(limits);
        let groups: Vec<DuplicateGroup> = equal_groups
            .iter()
            .map_while(|Equal { space, review, sites: sites_total, copies: e }| {
                let mut left = room.next()?;
                let mut of_group: Vec<_> = sites(e).into_iter().collect();
                // Stable: sites with as many copies stay in path order.
                of_group.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
                of_group.truncate(LISTED_SITES_MAX);
                let site = |((dir, rule), copies): ((&[u8], Rule), u64)| Site { directory: PathName::new(dir), rule, copies };
                let mut copies = Vec::new();
                for c in e {
                    let p = paths(c);
                    let n = room.take(&mut left, p.len());
                    if n == 0 {
                        break;
                    }
                    copies.push(PhysicalCopy::new(&self.seen[c.first], &p, n));
                }
                Some(DuplicateGroup {
                    sha256: hex(&self.seen[e[0].first].full.expect("a confirmed member has a full digest")),
                    size: size(e),
                    recoverable_bytes: *space,
                    physical_sharing_unknown: space.is_none(),
                    copies_detected: review[0],
                    copies_suspicious: review[1],
                    sites_total: *sites_total,
                    sites: of_group.into_iter().map(site).collect(),
                    copies_omitted: (e.len() - copies.len()) as u64,
                    copies,
                })
            })
            .collect();
        let mut room = Room::new(limits);
        let unresolved: Vec<UnresolvedGroup> = open_groups
            .iter()
            .map_while(|g| {
                let mut left = room.next()?;
                let n = room.take(&mut left, g.2.len());
                let member = |i: &usize| {
                    let s = &self.seen[*i];
                    UnresolvedMember { path: PathName::new(path(s)), cause: s.failed.unwrap_or(Cause::PeerUnresolved) }
                };
                Some(UnresolvedGroup {
                    size: g.0,
                    inodes: g.1,
                    bytes_to_verify: to_verify(g),
                    members: g.2[..n].iter().map(member).collect(),
                    members_omitted: (g.2.len() - n) as u64,
                })
            })
            .collect();
        let mut room = Room::new(limits);
        let hardlinks: Vec<PhysicalCopy> = linked
            .iter()
            .map_while(|c| {
                let p = paths(c);
                let mut left = room.next()?;
                Some(PhysicalCopy::new(&self.seen[c.first], &p, room.take(&mut left, p.len())))
            })
            .collect();
        DuplicateReport {
            algorithm: ALGORITHM,
            min_size: self.opts.min_size.max(1),
            complete: size_groups.unresolved == 0 && self.not_examined == 0 && !interrupted,
            files_compared: self.seen.len() as u64,
            files_empty: self.files_empty,
            files_below_min_size: self.files_below_min_size,
            objects_not_examined: self.not_examined,
            size_groups,
            groups_total: equal_groups.len() as u64,
            redundant_copies: equal_groups.iter().map(|g| g.copies.len() as u64 - 1).sum(),
            groups_in_several_sites: equal_groups.iter().filter(|g| g.sites > 1).count() as u64,
            groups_to_review: equal_groups.iter().filter(|g| g.to_review()).count() as u64,
            recoverable_bytes: equal_groups.iter().filter_map(|g| g.space).sum(),
            groups_sharing_unknown: equal_groups.iter().filter(|g| g.space.is_none()).count() as u64,
            bytes_to_verify: open_groups.iter().fold(0, |n, g| n.saturating_add(to_verify(g))),
            hardlinks_total: linked.len() as u64,
            reads: self.reads.clone(),
            groups_omitted: (equal_groups.len() - groups.len()) as u64,
            groups,
            unresolved_omitted: (open_groups.len() - unresolved.len()) as u64,
            unresolved,
            hardlinks_omitted: (linked.len() - hardlinks.len()) as u64,
            hardlinks,
        }
    }
}

/// A confirmed group before it becomes text.
struct Equal {
    space: Option<u64>,
    /// Copies that are detected, and suspicious.
    review: [u64; 2],
    sites: u64,
    copies: Vec<Inode>,
}

impl Equal {
    fn to_review(&self) -> bool {
        self.review != [0, 0]
    }
}

/// How much of the analysis is listed; the rest is counted.
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// Entries of each of the three lists.
    entries: usize,
    /// Paths of one entry.
    paths: usize,
    /// Paths of one list.
    list_paths: usize,
}

/// Entries listed in each of `groups`, `unresolved` and `hardlinks`.
pub const LISTED_ENTRIES_MAX: usize = 1000;
/// Paths listed per entry.
pub const LISTED_PATHS_MAX: usize = 100;
/// Sites listed of one group.
pub const LISTED_SITES_MAX: usize = 20;
/// Paths listed in each of the three lists.
pub const LISTED_LIST_PATHS_MAX: usize = 10_000;

const LISTED: Limits = Limits { entries: LISTED_ENTRIES_MAX, paths: LISTED_PATHS_MAX, list_paths: LISTED_LIST_PATHS_MAX };

/// What is left of the limits of one list.
struct Room {
    entries: usize,
    paths: usize,
    per_entry: usize,
}

impl Room {
    fn new(l: Limits) -> Self {
        Room { entries: l.entries, paths: l.list_paths, per_entry: l.paths }
    }

    /// The paths allowed for one more entry; `None` when the list is full.
    fn next(&mut self) -> Option<usize> {
        if self.paths == 0 {
            return None;
        }
        self.entries = self.entries.checked_sub(1)?;
        Some(self.per_entry)
    }

    /// Take up to `want` paths for an entry that may still list `left`.
    fn take(&mut self, left: &mut usize, want: usize) -> usize {
        let n = want.min(*left).min(self.paths);
        *left -= n;
        self.paths -= n;
        n
    }
}

/// Allocated bytes freed if one of the copies (each with the number of its scanned paths) is
/// kept; `None` when a copy may share its blocks with another file.
fn recoverable<'a>(copies: impl Iterator<Item = (&'a Seen, usize)>) -> Option<u64> {
    let (mut freeable, mut largest, mut linked_elsewhere) = (0u64, 0u64, false);
    for (s, paths) in copies {
        if s.sparse() || s.may_share_extents {
            return None;
        }
        // A copy with a link outside the scanned paths keeps its blocks whatever happens to
        // the listed ones, so it counts as the kept copy. Otherwise the largest one does.
        if s.links_elsewhere(paths) > 0 {
            linked_elsewhere = true;
        } else {
            freeable = freeable.saturating_add(s.allocated());
        }
        largest = largest.max(s.allocated());
    }
    Some(freeable - if linked_elsewhere { 0 } else { largest })
}

/// Bring the evidence of all paths of one inode into the first element. Two different
/// identities mean the file changed while the scan ran.
fn merge(run: &mut [Seen]) {
    let share = run.iter().any(|s| s.may_share_extents);
    if run.iter().any(|s| s.ident != run[0].ident || s.failed == Some(Cause::ChangedDuringScan)) {
        (run[0].full, run[0].partial, run[0].failed) = (None, None, Some(Cause::ChangedDuringScan));
    } else if let Some(best) = (0..run.len()).filter(|i| run[*i].failed.is_none()).max_by_key(|i| run[*i].full.is_some()) {
        // A path that could be read stands for the inode.
        run.swap(0, best);
    }
    run[0].may_share_extents = share;
}

/// The `duplicates` block of the scan report. Present only when it was requested.
#[derive(Debug, Clone, Serialize)]
pub struct DuplicateReport {
    pub algorithm: &'static str,
    pub min_size: u64,
    /// Every size group was decided and every object of the scope took part. When false the
    /// scan result is INCOMPLETE (exit 2) unless a rule matched.
    pub complete: bool,
    /// Regular files of at least `min_size` bytes.
    pub files_compared: u64,
    pub files_empty: u64,
    pub files_below_min_size: u64,
    /// Objects whose size is unknown, so that no size group can hold them (not listed by
    /// discovery, or changed while the scan ran).
    pub objects_not_examined: u64,
    pub size_groups: SizeGroups,
    /// Confirmed groups, listed or not. All numbers of this block cover everything found; only
    /// the lists are bounded ([`LISTED_ENTRIES_MAX`], [`LISTED_PATHS_MAX`], [`LISTED_LIST_PATHS_MAX`]).
    pub groups_total: u64,
    /// Confirmed copies beyond the first of each group (hardlinks are not copies).
    pub redundant_copies: u64,
    /// Groups with copies in more than one site.
    pub groups_in_several_sites: u64,
    /// Groups with a copy that is detected or suspicious.
    pub groups_to_review: u64,
    /// Sum over the groups that state it.
    pub recoverable_bytes: u64,
    pub groups_sharing_unknown: u64,
    /// Bytes of the unresolved members.
    pub bytes_to_verify: u64,
    /// Inodes found under several paths, listed or not.
    pub hardlinks_total: u64,
    pub reads: Reads,
    /// Confirmed groups: those to review first, then most recoverable space first; without a savings claim last.
    pub groups: Vec<DuplicateGroup>,
    pub groups_omitted: u64,
    /// Most bytes to verify first; `size_groups.unresolved` counts all.
    pub unresolved: Vec<UnresolvedGroup>,
    pub unresolved_omitted: u64,
    /// Inodes found under several paths: one physical copy each, no space recoverable.
    pub hardlinks: Vec<PhysicalCopy>,
    pub hardlinks_omitted: u64,
}

/// Size groups with at least two distinct inodes: examined = confirmed + distinct + unresolved.
/// A group with unresolved members counts as unresolved even if some of its members are
/// confirmed duplicates (those are listed in `groups` as well).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SizeGroups {
    pub examined: u64,
    pub confirmed: u64,
    pub distinct: u64,
    pub unresolved: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateGroup {
    pub sha256: String,
    pub size: u64,
    /// Allocated bytes freed if one copy is kept; null when physical sharing is unknown.
    pub recoverable_bytes: Option<u64>,
    /// A copy is sparse or lies on a filesystem whose files can share extents.
    pub physical_sharing_unknown: bool,
    /// Copies that this scan detects. A detection is never passed on to the other copies. If only some are detected, the
    /// files were not checked in the same way, for example because one could not be read to its end by the rules.
    pub copies_detected: u64,
    pub copies_suspicious: u64,
    pub sites_total: u64,
    /// Those with the most copies first, at most [`LISTED_SITES_MAX`].
    pub sites: Vec<Site>,
    /// In path order.
    pub copies: Vec<PhysicalCopy>,
    pub copies_omitted: u64,
}

/// A site with copies of one group.
#[derive(Debug, Clone, Serialize)]
pub struct Site {
    #[serde(flatten)]
    pub directory: PathName,
    pub rule: Rule,
    pub copies: u64,
}

/// One physical copy (inode) and the scanned paths that lead to it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PhysicalCopy {
    pub paths: Vec<PathName>,
    pub paths_omitted: u64,
    /// Device as `major:minor`.
    pub device: String,
    pub inode: u64,
    pub allocated_bytes: u64,
    pub sparse: bool,
    /// The filesystem can share extents between files, or is not known not to.
    pub may_share_extents: bool,
    /// Hardlinks of this inode that were not among the scanned paths.
    pub links_elsewhere: u64,
}

impl PhysicalCopy {
    /// With the first `listed` of its `paths`.
    fn new(s: &Seen, paths: &[&[u8]], listed: usize) -> Self {
        PhysicalCopy {
            paths: paths[..listed].iter().map(|p| PathName::new(p)).collect(),
            paths_omitted: (paths.len() - listed) as u64,
            device: format!("{}:{}", s.ident.dev_major, s.ident.dev_minor),
            inode: s.ident.ino,
            allocated_bytes: s.allocated(),
            sparse: s.sparse(),
            may_share_extents: s.may_share_extents,
            links_elsewhere: s.links_elsewhere(paths.len()),
        }
    }
}

/// A path; when it is not valid UTF-8, also its exact bytes, so that two paths with the
/// same lossy text stay distinguishable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PathName {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
}

impl PathName {
    pub fn of(p: &Path) -> Self {
        Self::new(p.as_os_str().as_bytes())
    }

    pub(crate) fn new(b: &[u8]) -> Self {
        let p = Path::new(std::ffi::OsStr::from_bytes(b));
        PathName { path: p.to_string_lossy().into_owned(), path_hex: p.to_str().is_none().then(|| hex(b)) }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UnresolvedGroup {
    pub size: u64,
    /// Distinct inodes in the size group, resolved ones included.
    pub inodes: u64,
    pub bytes_to_verify: u64,
    /// The members that could not be compared.
    pub members: Vec<UnresolvedMember>,
    pub members_omitted: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct UnresolvedMember {
    #[serde(flatten)]
    pub path: PathName,
    pub cause: Cause,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Disposition;

    const BIG: u64 = PARTIAL_SKIP_MAX + 1;

    struct Fx {
        seen: Vec<Seen>,
        files: Vec<FileEntry>,
    }
    impl Fx {
        fn new() -> Self {
            Fx { seen: Vec::new(), files: Vec::new() }
        }
        /// A file `path` of inode `ino`, fully allocated, on a filesystem without sharing.
        fn file(&mut self, path: &str, ino: u64, size: u64) -> &mut Seen {
            let mut r = FileResult::new(path.into(), false, size, Disposition::Scanned, vec![], vec![], false, 0);
            r.path_bytes = path.as_bytes().to_vec();
            let ident = Identity { dev_major: 8, dev_minor: 1, ino, size, mtime: (1, 0), ctime: (1, 0) };
            let storage = Storage { blocks: size.div_ceil(4096) * 8, nlink: 1 };
            self.seen.push(Seen::new(ident, storage, Evidence::default(), &r, false).at(self.files.len()));
            self.files.push(FileEntry::of(&r));
            self.seen.last_mut().unwrap()
        }
        fn plan(&self) -> Plan {
            Plan::new(self.seen.clone(), Options { min_size: 1 })
        }
    }

    fn answer(p: &mut Plan, stage: Stage, digest: impl Fn(u64) -> Result<Option<[u8; 32]>, Cause>) -> usize {
        let slots = p.slots(stage);
        for slot in &slots {
            let result = digest(p.seen[*slot].ident.ino);
            p.apply(Done { slot: *slot, stage, result, bytes_read: 1 });
        }
        slots.len()
    }

    #[test]
    fn per_file_state_stays_small() {
        assert!(size_of::<Seen>() <= 128, "{}", size_of::<Seen>());
    }

    #[test]
    fn equal_partial_digests_never_confirm() {
        let mut f = Fx::new();
        f.file("/a", 1, BIG);
        f.file("/b", 2, BIG);
        let mut p = f.plan();
        assert_eq!(answer(&mut p, Stage::Partial, |_| Ok(Some([7; 32]))), 2);
        assert_eq!(p.slots(Stage::Full).len(), 2, "equal partials need full digests");
        // Decided now, without the full digests, the pair is unresolved, not a duplicate.
        let early = p.clone().finish(&f.files, &[], false);
        assert!(early.groups.is_empty() && !early.complete, "{early:?}");
        assert_eq!((early.size_groups.unresolved, early.bytes_to_verify), (1, 2 * BIG));
        // Different full digests under equal partials: distinct.
        answer(&mut p, Stage::Full, |i| Ok(Some([i as u8; 32])));
        let r = p.finish(&f.files, &[], false);
        assert_eq!((r.size_groups.distinct, r.groups.len(), r.complete), (1, 0, true));
    }

    #[test]
    fn different_partials_need_no_full_read() {
        let mut f = Fx::new();
        for i in 1..=3 {
            f.file(&format!("/{i}"), i, BIG);
        }
        let mut p = f.plan();
        // 1 and 2 share their ends, 3 does not.
        answer(&mut p, Stage::Partial, |i| Ok(Some([u8::from(i == 3); 32])));
        assert_eq!(answer(&mut p, Stage::Full, |_| Ok(Some([9; 32]))), 2);
        let r = p.finish(&f.files, &[], false);
        assert_eq!((r.groups.len(), r.groups[0].copies.len(), r.size_groups.confirmed, r.complete), (1, 2, 1, true));
    }

    #[test]
    fn small_files_skip_the_partial_stage_and_single_sizes_are_never_read() {
        let mut f = Fx::new();
        f.file("/a", 1, PARTIAL_SKIP_MAX);
        f.file("/b", 2, PARTIAL_SKIP_MAX);
        f.file("/alone", 3, BIG);
        let p = f.plan();
        assert!(p.slots(Stage::Partial).is_empty());
        assert_eq!(p.slots(Stage::Full).len(), 2);
        assert_eq!(p.groups.len(), 1);
    }

    #[test]
    fn hardlinks_are_one_copy_and_never_recoverable() {
        let mut f = Fx::new();
        for (path, ino) in [("/a", 1), ("/a2", 1), ("/b", 2)] {
            let s = f.file(path, ino, 4096);
            s.full = Some([1; 32]);
            s.storage.nlink = if ino == 1 { 2 } else { 1 };
        }
        let r = f.plan().finish(&f.files, &[], false);
        assert_eq!((r.groups[0].copies.len(), r.redundant_copies, r.recoverable_bytes), (2, 1, 4096), "{r:?}");
        assert_eq!((r.hardlinks.len(), r.hardlinks[0].paths.len()), (1, 2));
        // Links of one inode alone form no group at all.
        f.seen.pop();
        let r = f.plan().finish(&f.files, &[], false);
        assert_eq!((r.groups.len(), r.recoverable_bytes, r.hardlinks.len(), r.size_groups.examined), (0, 0, 1, 0));
    }

    #[test]
    fn lists_are_bounded_and_every_number_stays_exact() {
        let mut f = Fx::new();
        let add = |f: &mut Fx, path: String, ino: u64, size: u64, digest: Option<u8>| {
            let s = f.file(&path, ino, size);
            (s.full, s.storage.nlink) = (digest.map(|d| [d; 32]), 1);
            s.failed = digest.is_none().then_some(Cause::PermissionDenied);
        };
        for g in 0..5u64 {
            for i in 0..4 {
                add(&mut f, format!("/dup/{g}/{i}"), 100 + 10 * g + i, 4096 * (g + 1), Some(1));
                add(&mut f, format!("/open/{g}/{i}"), 200 + 10 * g + i, 1_000_000 + g, None);
                add(&mut f, format!("/link/{g}/{i}"), 300 + g, 2_000_000 + g, Some(1));
            }
        }
        let all = f.plan().finish(&f.files, &[], false);
        assert_eq!((all.groups.len(), all.unresolved.len(), all.hardlinks.len()), (5, 5, 5));
        assert_eq!((all.groups_omitted, all.unresolved_omitted, all.hardlinks_omitted), (0, 0, 0));
        let numbers = |r: &DuplicateReport| {
            let n =
                [r.groups_total, r.redundant_copies, r.recoverable_bytes, r.groups_sharing_unknown, r.bytes_to_verify, r.hardlinks_total];
            (n, r.size_groups.clone(), r.complete)
        };
        assert_eq!(numbers(&all).0, [5, 15, 3 * 4096 * 15, 0, 4 * 5_000_010, 5]);
        let listed = |entries, paths, list_paths| f.plan().finish_listing((&f.files, &[]), false, Limits { entries, paths, list_paths });
        let shape = |r: &DuplicateReport| {
            let g: Vec<_> = r.groups.iter().map(|g| (g.copies.len(), g.copies_omitted)).collect();
            let u: Vec<_> = r.unresolved.iter().map(|g| (g.members.len(), g.members_omitted)).collect();
            let h: Vec<_> = r.hardlinks.iter().map(|c| (c.paths.len(), c.paths_omitted)).collect();
            assert!(g == u && u == h, "{r:?}");
            assert_eq!([r.groups_omitted, r.unresolved_omitted, r.hardlinks_omitted], [5 - g.len() as u64; 3]);
            assert_eq!(numbers(r), numbers(&all));
            assert_eq!(r.groups.first().map(|g| g.size), Some(4096 * 5), "the most important first");
            g
        };
        assert_eq!(shape(&listed(2, 3, 100)), [(3, 1), (3, 1)]);
        assert_eq!(shape(&listed(5, 100, 6)), [(4, 0), (2, 2)]);
        assert_eq!(shape(&listed(5, 100, 8)), [(4, 0), (4, 0)]);
        assert_eq!(shape(&listed(9, 4, 20)), [(4, 0); 5]);
        // One inode with many paths among the copies: its paths are cut, not the copy.
        add(&mut f, "/dup/4/0b".into(), 140, 4096 * 5, Some(1));
        let r = f.plan().finish_listing((&f.files, &[]), false, Limits { entries: 1, paths: 1, list_paths: 9 });
        assert_eq!((r.groups[0].copies.len(), r.groups[0].copies_omitted, r.redundant_copies), (1, 3, 15));
        assert_eq!((r.groups[0].copies[0].paths.len(), r.groups[0].copies[0].paths_omitted), (1, 1));
    }

    /// Sites and detections of a group: hardlinks add no copy, a detection stays with its file, and the group comes first.
    #[test]
    fn a_group_names_its_sites_and_what_is_to_be_reviewed() {
        let mut f = Fx::new();
        for (path, ino, size) in [
            ("/www/a/1", 1, 9000),
            ("/www/a/2", 2, 9000),
            ("/www/b/1", 3, 9000),
            ("/www/c/link", 3, 9000),
            ("/www/a/x", 4, 1 << 20),
            ("/www/a/y", 5, 1 << 20),
        ] {
            f.file(path, ino, size).full = Some([1; 32]);
        }
        f.files[2].status = DetectionStatus::Detected;
        let r = f.plan().finish(&f.files, &[PathBuf::from("/www")], false);
        assert_eq!((r.groups_total, r.groups_in_several_sites, r.groups_to_review), (2, 1, 1));
        let g = &r.groups[0];
        assert_eq!(
            (g.size, g.copies_detected, g.copies_suspicious, g.sites_total, g.copies.len()),
            (9000, 1, 0, 3, 3),
            "before the larger one"
        );
        let sites: Vec<_> = g.sites.iter().map(|s| (s.directory.path.as_str(), s.copies)).collect();
        assert_eq!(sites, [("/www/a", 2), ("/www/b", 1), ("/www/c", 1)]);
        assert_eq!((r.groups[1].sites_total, r.groups[1].copies_detected), (1, 0));
    }

    #[test]
    fn the_sites_of_a_group_are_bounded() {
        let mut f = Fx::new();
        for i in 0..LISTED_SITES_MAX + 5 {
            f.file(&format!("/www/s{i:03}/f"), i as u64 + 1, 100).full = Some([1; 32]);
        }
        let g = f.plan().finish(&f.files, &[PathBuf::from("/www")], false).groups.remove(0);
        assert_eq!((g.sites_total, g.sites.len()), (LISTED_SITES_MAX as u64 + 5, LISTED_SITES_MAX));
    }

    #[test]
    fn a_link_outside_the_scan_keeps_its_copy() {
        let mut f = Fx::new();
        for (path, ino, nlink) in [("/a", 1, 2), ("/b", 2, 2)] {
            let s = f.file(path, ino, 4096);
            s.full = Some([1; 32]);
            s.storage.nlink = nlink;
        }
        assert_eq!(f.plan().finish(&f.files, &[], false).recoverable_bytes, 0, "removing either path frees nothing");
        f.seen[1].storage.nlink = 1;
        assert_eq!(f.plan().finish(&f.files, &[], false).recoverable_bytes, 4096);
    }

    #[test]
    fn no_savings_claim_when_blocks_may_be_shared() {
        for sparse in [true, false] {
            let mut f = Fx::new();
            f.file("/a", 1, 8192).full = Some([1; 32]);
            let b = f.file("/b", 2, 8192);
            b.full = Some([1; 32]);
            if sparse {
                b.storage.blocks = 8;
            } else {
                b.may_share_extents = true;
            }
            let r = f.plan().finish(&f.files, &[], false);
            assert_eq!((r.groups[0].recoverable_bytes, r.groups[0].physical_sharing_unknown), (None, true));
            assert_eq!((r.recoverable_bytes, r.groups_sharing_unknown, r.complete), (0, 1, true));
        }
    }

    #[test]
    fn a_changed_or_unreadable_member_is_never_confirmed() {
        for cause in [Cause::ChangedDuringScan, Cause::PermissionDenied, Cause::IoError] {
            let mut f = Fx::new();
            for i in 1..=3 {
                f.file(&format!("/{i}"), i, 100).full = Some([1; 32]);
            }
            let mut p = f.plan();
            answer(&mut p, Stage::Recheck, |i| if i == 2 { Err(cause) } else { Ok(None) });
            let r = p.finish(&f.files, &[], false);
            assert_eq!((r.groups.len(), r.groups[0].copies.len()), (1, 2), "the other two stay confirmed");
            assert_eq!((r.size_groups.unresolved, r.unresolved[0].members[0].cause, r.complete), (1, cause, false));
        }
    }

    #[test]
    fn a_member_with_only_unresolved_peers_is_not_read_and_stays_unresolved() {
        let mut f = Fx::new();
        f.file("/a", 1, 100).failed = Some(Cause::PermissionDenied);
        f.file("/b", 2, 100);
        let p = f.plan();
        assert!(p.slots(Stage::Full).is_empty());
        let r = p.finish(&f.files, &[], false);
        let causes: Vec<Cause> = r.unresolved[0].members.iter().map(|m| m.cause).collect();
        assert_eq!((causes, r.bytes_to_verify), (vec![Cause::PermissionDenied, Cause::PeerUnresolved], 200));
    }

    #[test]
    fn interruption_leaves_unread_members_unresolved_and_keeps_what_was_proven() {
        let mut f = Fx::new();
        f.file("/a", 1, 100).full = Some([1; 32]);
        f.file("/b", 2, 100).full = Some([1; 32]);
        f.file("/c", 3, 200);
        f.file("/d", 4, 200);
        let mut p = f.plan();
        for stage in [Stage::Partial, Stage::Full, Stage::Recheck] {
            answer(&mut p, stage, |_| Err(Cause::Interrupted));
        }
        let r = p.finish(&f.files, &[], true);
        assert_eq!((r.groups.len(), r.size_groups.confirmed, r.size_groups.unresolved), (1, 1, 1));
        assert!(r.unresolved[0].members.iter().all(|m| m.cause == Cause::Interrupted));
        // An interrupted scan is never complete, even with every known group decided.
        assert!(!r.complete && !Fx::new().plan().finish(&[], &[], true).complete);
    }

    #[test]
    fn two_identities_of_one_inode_mean_it_changed() {
        let mut f = Fx::new();
        f.file("/a", 1, 100).full = Some([1; 32]);
        let s = f.file("/a2", 1, 100);
        s.full = Some([1; 32]);
        s.ident.ctime = (2, 0);
        f.file("/b", 2, 100).full = Some([1; 32]);
        let r = f.plan().finish(&f.files, &[], false);
        assert_eq!((r.groups.len(), r.unresolved[0].members[0].cause), (0, Cause::ChangedDuringScan), "{r:?}");
    }

    #[test]
    fn empty_and_small_files_are_counted_not_compared() {
        let mut f = Fx::new();
        for (i, size) in [0, 0, 5, 5, 10, 10].into_iter().enumerate() {
            f.file(&format!("/{i}"), i as u64 + 1, size).full = Some([1; 32]);
        }
        let r = Plan::new(f.seen.clone(), Options { min_size: 10 }).finish(&f.files, &[], false);
        assert_eq!((r.files_empty, r.files_below_min_size, r.files_compared, r.groups.len()), (2, 2, 2, 1));
        // A minimum of 0 still leaves empty files out.
        let r = Plan::new(f.seen.clone(), Options { min_size: 0 }).finish(&f.files, &[], false);
        assert_eq!((r.files_empty, r.groups.len(), r.min_size), (2, 2, 1));
    }

    #[test]
    fn groups_are_ordered_by_recoverable_space_and_paths_stay_distinguishable() {
        let mut f = Fx::new();
        for (i, (size, share)) in
            [(4096, false), (4096, false), (1 << 20, false), (1 << 20, false), (1 << 30, true), (1 << 30, true)].into_iter().enumerate()
        {
            let s = f.file(&format!("/{i}"), i as u64 + 1, size);
            (s.full, s.may_share_extents) = (Some([1; 32]), share);
        }
        let r = f.plan().finish(&f.files, &[], false);
        assert_eq!(r.groups.iter().map(|g| g.recoverable_bytes).collect::<Vec<_>>(), [Some(1 << 20), Some(4096), None]);
        let (a, b) = (PathName::new(b"/x\xff"), PathName::new(b"/x\xfe"));
        assert_eq!((&a.path, a.path_hex.as_deref()), (&b.path, Some("2f78ff")));
        assert_ne!(a, b);
    }
}
