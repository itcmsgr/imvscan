// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Local integrity baselines: what a directory was like at one time, and what differs from it now
// Implements: ADR-079
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — comparison as a stream, rules and tests
// =============================================================================
//! Local integrity baselines (`imvscan baseline create`, `imvscan scan --baseline`), for any directory.
//!
//! Integrity only: what is new, gone or different since a time that the administrator chose. A difference is
//! evidence, never a detection, and a file that is equal to the baseline is scanned like any other. The
//! baseline can contain malware from before; the files that were detected then are named in every report.
//!
//! Both commands are normal scans. The walk also describes directories, links and other objects
//! ([`crate::filesystem::walker::WalkOptions::describe`]), and every file is read again, so that a change with an old size and
//! time is seen too. Nothing else changes in the scan.
//!
//! [`Watch::add`] gets every object as the scan finds it, so there is no list of all files in memory:
//! a new baseline is written at once ([`crate::state::baseline`]), and a comparison looks up one entry and keeps
//! four bits of it. Missing objects are known at the end, and only if the scan was not stopped.
//!
//! What was not seen is not missing. Nothing is said about objects below a directory that could not be listed, now or when
//! the baseline was made, or that is a mount point now and was none, or the reverse: UNVERIFIABLE.
//!
//! A baseline is never made, replaced or trusted automatically.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde::Serialize;

use crate::engine::{Content, Event};
use crate::filesystem::walker::Object;
use crate::filesystem::{Kind, Meta};
use crate::intel::cms::{Detection, Integrity};
use crate::intel::duplicates::{Cause, PathName};
use crate::model::{DetectionStatus, FileResult, Reason, hex};
use crate::state::StateError;
use crate::state::baseline::{Baseline, DETECTED, Entry, Header, LISTED, MOUNT, NOTHING, SUSPICIOUS, Writer};

/// The explanation at the top of the block.
pub const NOTE: &str = "The baseline shows the state at the time when it was made. It can contain malware from before, and it is not made or \
     replaced automatically. VERIFIED means only that an object is equal to the baseline; a file is scanned like any other and can be \
     detected. A difference is no detection: updates and normal work cause differences too";

/// Objects listed of each kind; those with a detection come first.
pub const LISTED_MAX: usize = 100;

/// What the command asks for.
pub enum Wanted {
    Create { name: String },
    Compare { baseline: Box<Baseline>, fail_on_change: bool },
}

impl Wanted {
    pub fn fail_on_change(&self) -> bool {
        matches!(self, Wanted::Compare { fail_on_change: true, .. })
    }
}

/// The directory of a baseline.
pub fn directory(b: &Baseline) -> Option<PathBuf> {
    b.header.directory_bytes().map(|d| PathBuf::from(OsStr::from_bytes(&d)))
}

/// Why nothing or not everything can be said about an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    ChangedDuringScan,
    PermissionDenied,
    IoError,
    /// Not read to its end: too many holes, or a limit of the scan.
    NotReadCompletely,
    /// The directory, or one above it, could not be listed in this scan.
    DirectoryNotListed,
    /// The same when the baseline was made.
    DirectoryNotInBaseline,
    /// The directory, or one above it, is a mount point now and was none, or the reverse.
    MountChanged,
    /// The baseline does not have what is needed: the object could not be read then.
    NotInBaseline,
}

/// Every gap with its name in reports and its text.
pub const GAPS: &[(Gap, &str, &str)] = &[
    (Gap::ChangedDuringScan, "changed_during_scan", "it changed while it was read"),
    (Gap::PermissionDenied, "permission_denied", "permission denied"),
    (Gap::IoError, "io_error", "gone or not readable"),
    (Gap::NotReadCompletely, "not_read_completely", "not read to its end"),
    (Gap::DirectoryNotListed, "directory_not_listed", "its directory could not be listed"),
    (Gap::DirectoryNotInBaseline, "directory_not_in_baseline", "its directory could not be listed when the baseline was made"),
    (Gap::MountChanged, "mount_changed", "its directory is on another mount than when the baseline was made, or a mount is missing"),
    (Gap::NotInBaseline, "not_in_baseline", "it could not be read when the baseline was made"),
];

impl From<Cause> for Gap {
    fn from(c: Cause) -> Self {
        match c {
            Cause::ChangedDuringScan => Gap::ChangedDuringScan,
            Cause::PermissionDenied => Gap::PermissionDenied,
            Cause::IoError => Gap::IoError,
            Cause::SparseHoleBudget | Cause::Interrupted | Cause::Deadline | Cause::PeerUnresolved => Gap::NotReadCompletely,
        }
    }
}

fn gap(r: Option<&Reason>) -> Gap {
    r.map_or(Gap::IoError, |r| Cause::of(std::slice::from_ref(r), Cause::IoError).unwrap_or(Cause::IoError).into())
}

/// What differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// Another kind of object; nothing else is compared then.
    Type,
    Content,
    /// The target of a symbolic link.
    Target,
    Mode,
    Owner,
    Group,
}

pub const CHANGES: &[&str] = &["type", "content", "target", "mode", "owner", "group"];
pub const KINDS: &[&str] = &["file", "directory", "link", "other"];

/// The recorded state of an object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct State {
    pub kind: &'static str,
    /// Permission bits, octal.
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
    /// Of files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// For information: a new time alone is no difference. Null: before 1970, which cannot be shown.
    pub modified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<PathName>,
}

fn state(m: &Meta, content: Option<&[u8]>) -> State {
    let time = u64::try_from(m.mtime.0).ok().and_then(|s| UNIX_EPOCH.checked_add(Duration::new(s, m.mtime.1)));
    State {
        kind: match m.kind {
            Kind::File => "file",
            Kind::Directory => "directory",
            Kind::Link => "link",
            Kind::Other => "other",
        },
        mode: format!("{:04o}", m.mode),
        uid: m.uid,
        gid: m.gid,
        size: (m.kind == Kind::File).then_some(m.size),
        modified_at: time.map(crate::platform::rfc3339_utc),
        sha256: content.filter(|_| m.kind == Kind::File).map(hex),
        target: content.filter(|_| m.kind == Kind::Link).map(PathName::new),
    }
}

/// One object in a list of the report: two separate statements about it.
#[derive(Debug, Clone, Serialize)]
pub struct Listed {
    #[serde(flatten)]
    pub path: PathName,
    pub integrity: Integrity,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<Change>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Gap>,
    /// What this scan says about the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detection: Option<Detection>,
    /// An unexpected file: a missing file had exactly this content. No proof that it was renamed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_content_as: Option<PathName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<State>,
}

/// A file that was detected or suspicious when the baseline was made.
#[derive(Debug, Clone, Serialize)]
pub struct Earlier {
    #[serde(flatten)]
    pub path: PathName,
    pub detection: Detection,
}

/// The `baseline_integrity` block of the scan report. Present only when it was requested.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub note: &'static str,
    /// `created`, `not_created` or `compared`.
    pub action: &'static str,
    pub name: String,
    /// SHA-256 of the file of the baseline. Null if there is none.
    pub seal: Option<String>,
    pub directory: PathName,
    pub created_at: Option<String>,
    /// Objects of the baseline: files, directories, links and others.
    pub entries: u64,
    pub files: u64,
    pub directories: u64,
    pub links: u64,
    pub other: u64,
    /// Objects of the baseline that can never be compared completely: they could not be read when it was made.
    pub incomplete_entries: u64,
    /// Every object was compared. When false, the result of the scan is INCOMPLETE (exit 2) unless there are files to
    /// review.
    pub complete: bool,
    /// Why the baseline was not made or the comparison ended early.
    pub problem: Option<String>,
    /// Numbers of objects. They are all zero for a new baseline.
    pub verified: u64,
    pub modified: u64,
    pub unexpected: u64,
    pub missing: u64,
    pub unverifiable: u64,
    /// Entries of the baseline that a stopped scan did not reach: nothing is said about them.
    pub not_reached: u64,
    /// VERIFIED files that this scan detects or finds suspicious: they were like this before.
    pub verified_to_review: Vec<Listed>,
    pub verified_to_review_total: u64,
    pub modified_listed: Vec<Listed>,
    pub unexpected_listed: Vec<Listed>,
    pub missing_listed: Vec<Listed>,
    pub unverifiable_listed: Vec<Listed>,
    /// Files that were detected or suspicious when the baseline was made, in path order. Empty for a new baseline: the
    /// report itself lists them.
    pub detected_when_created: Vec<Earlier>,
    pub detected_when_created_total: u64,
}

impl Report {
    fn new(action: &'static str, h: &Header, seal: Option<String>, directory: &Path) -> Self {
        Report {
            note: NOTE,
            action,
            name: h.name.clone(),
            seal,
            directory: PathName::of(directory),
            created_at: Some(h.created_at.clone()).filter(|t| !t.is_empty()),
            entries: h.entries(),
            files: h.files,
            directories: h.directories,
            links: h.links,
            other: h.other,
            incomplete_entries: h.incomplete,
            complete: true,
            problem: None,
            verified: 0,
            modified: 0,
            unexpected: 0,
            missing: 0,
            unverifiable: 0,
            not_reached: 0,
            verified_to_review: Vec::new(),
            verified_to_review_total: 0,
            modified_listed: Vec::new(),
            unexpected_listed: Vec::new(),
            missing_listed: Vec::new(),
            unverifiable_listed: Vec::new(),
            detected_when_created: Vec::new(),
            detected_when_created_total: h.files_detected + h.files_suspicious,
        }
    }

    pub fn differences(&self) -> u64 {
        self.modified + self.unexpected + self.missing
    }
}

/// The first objects of one kind: those to review first, then by path.
#[derive(Default)]
struct First {
    entries: BTreeMap<(bool, Vec<u8>), Listed>,
    total: u64,
}

impl First {
    fn add(&mut self, path: &[u8], review: bool, l: impl FnOnce() -> Listed) {
        self.total += 1;
        let key = (!review, path.to_vec());
        if self.entries.len() >= LISTED_MAX {
            if self.entries.last_key_value().is_some_and(|(last, _)| *last <= key) {
                return;
            }
            self.entries.pop_last();
        }
        self.entries.insert(key, l());
    }

    fn list(self) -> (Vec<Listed>, u64) {
        (self.entries.into_values().collect(), self.total)
    }
}

/// One bit per entry of the baseline.
struct Bits(Vec<u64>);

impl Bits {
    fn new(n: u64) -> Self {
        Bits(vec![0; n.div_ceil(64) as usize])
    }

    fn set(&mut self, n: u32) {
        // The numbers are those of a sealed file; one outside the header's count is left out.
        if let Some(w) = self.0.get_mut(n as usize / 64) {
            *w |= 1 << (n % 64);
        }
    }

    fn has(&self, n: u32) -> bool {
        self.0.get(n as usize / 64).is_some_and(|w| w & (1 << (n % 64)) != 0)
    }

    fn count(&self) -> u64 {
        self.0.iter().map(|w| u64::from(w.count_ones())).sum()
    }
}

/// An object as this scan found it.
struct Now<'a> {
    meta: Option<Meta>,
    /// The checksum of a file or the target of a link; the gap says why there is none.
    content: Result<Option<&'a [u8]>, Gap>,
    flags: u8,
    status: Option<DetectionStatus>,
}

impl<'a> Now<'a> {
    fn file(r: &FileResult, c: &'a Content) -> Self {
        let content = c.sha256.as_ref().map(|d| Some(&d[..])).map_err(|c| (*c).into());
        Now { meta: Some(c.meta), content, flags: 0, status: Some(r.detection_status()) }
    }

    fn object(o: &'a Object) -> Self {
        let link = o.meta.is_some_and(|m| m.kind == Kind::Link);
        let content = match (&o.target, &o.problem) {
            (Some(t), _) => Ok(Some(t.as_slice())),
            (None, Some(p)) => Err(gap(Some(p))),
            (None, None) if link => Err(Gap::IoError),
            (None, None) => Ok(None),
        };
        let flags = if o.entered { LISTED } else { 0 } | if o.mount { MOUNT } else { 0 };
        Now { meta: o.meta, content, flags, status: None }
    }

    fn review(&self) -> bool {
        matches!(self.status, Some(DetectionStatus::Detected | DetectionStatus::Suspicious))
    }
}

/// What differs between two states of the same kind, and whether something could not be compared.
fn changes(b: &Entry, before: &Meta, now: &Meta, content: Result<Option<&[u8]>, Gap>) -> (Vec<Change>, Option<Gap>) {
    if before.kind != now.kind {
        return (vec![Change::Type], None);
    }
    let (mut v, mut gap) = (Vec::new(), None);
    if matches!(now.kind, Kind::File | Kind::Link) {
        let what = if now.kind == Kind::File { Change::Content } else { Change::Target };
        match (b.content.as_deref(), content) {
            (Some(x), Ok(Some(y))) if x == y => {}
            (Some(_), Ok(Some(_))) => v.push(what),
            // Another size is another content, whatever could be read; unless the file is changing just now.
            (_, c) if before.size != now.size && c != Err(Gap::ChangedDuringScan) => v.push(what),
            (_, Err(g)) => gap = Some(g),
            (_, Ok(_)) => gap = Some(Gap::NotInBaseline),
        }
    } else if let Err(g) = content {
        gap = Some(g);
    }
    // The permissions of a link have no meaning.
    if before.mode != now.mode && now.kind != Kind::Link {
        v.push(Change::Mode);
    }
    if before.uid != now.uid {
        v.push(Change::Owner);
    }
    if before.gid != now.gid {
        v.push(Change::Group);
    }
    (v, gap)
}

struct Compare {
    baseline: Box<Baseline>,
    directory: PathBuf,
    /// Found in this scan.
    seen: Bits,
    /// Counted as something else than VERIFIED.
    differs: Bits,
    /// Directories whose content is not completely known in this scan.
    unlisted: Bits,
    /// Directories of which nothing below can be compared: another mount, or not listed for the baseline.
    moved: Bits,
    unknown: Bits,
    /// The last directory that was asked for and what applies to everything in it.
    last: Option<(Vec<u8>, Option<Gap>)>,
    verified: u64,
    review: First,
    modified: First,
    unexpected: First,
    missing: First,
    unverifiable: First,
}

/// The path of the directory above.
fn parent(path: &[u8]) -> Option<&[u8]> {
    if path.is_empty() {
        return None;
    }
    Some(path.iter().rposition(|b| *b == b'/').map_or(&[][..], |i| &path[..i]))
}

impl Compare {
    fn new(baseline: Box<Baseline>, directory: PathBuf) -> Self {
        let bits = || Bits::new(baseline.header.entries());
        let (seen, differs, unlisted, moved, unknown) = (bits(), bits(), bits(), bits(), bits());
        Compare {
            baseline,
            directory,
            seen,
            differs,
            unlisted,
            moved,
            unknown,
            last: None,
            verified: 0,
            review: First::default(),
            modified: First::default(),
            unexpected: First::default(),
            missing: First::default(),
            unverifiable: First::default(),
        }
    }

    fn listed(&self, path: &[u8], integrity: Integrity, before: Option<&Entry>, now: Option<&Now<'_>>) -> Listed {
        let of = |m: Option<Meta>, c: Option<&[u8]>| m.map(|m| state(&m, c));
        Listed {
            path: PathName::of(&full(&self.directory, path)),
            integrity,
            changed: Vec::new(),
            reason: None,
            detection: now.and_then(|n| n.status).map(Into::into),
            same_content_as: None,
            before: before.and_then(|b| of(b.meta, b.content.as_deref())),
            now: now.and_then(|n| of(n.meta, n.content.ok().flatten())),
        }
    }

    fn say_unverifiable(&mut self, path: &[u8], reason: Gap, before: Option<&Entry>, now: Option<&Now<'_>>) {
        if let Some(b) = before {
            self.differs.set(b.n);
        }
        let l = Listed { reason: Some(reason), ..self.listed(path, Integrity::Unverifiable, before, now) };
        self.unverifiable.add(path, now.is_some_and(Now::review), || l);
    }

    /// Why nothing can be compared below the directory `dir`, if that is so.
    fn closed(&mut self, dir: &[u8]) -> Result<Option<Gap>, StateError> {
        if let Some((d, g)) = &self.last
            && d == dir
        {
            return Ok(*g);
        }
        let (mut at, mut found) = (Some(dir), None);
        while let Some(d) = at {
            if let Some(e) = self.baseline.get(d)? {
                if self.moved.has(e.n) {
                    found = Some(Gap::MountChanged);
                } else if self.unknown.has(e.n) {
                    found = Some(Gap::DirectoryNotInBaseline);
                }
            }
            at = if found.is_some() { None } else { parent(d) };
        }
        self.last = Some((dir.to_vec(), found));
        Ok(found)
    }

    fn add(&mut self, path: &[u8], now: &Now<'_>) -> Result<(), StateError> {
        let before = self.baseline.get(path)?;
        if let Some(b) = &before {
            self.seen.set(b.n);
        }
        let above = match parent(path) {
            Some(dir) => self.closed(dir)?,
            None => None,
        };
        if let Some(g) = above {
            self.say_unverifiable(path, g, before.as_ref(), Some(now));
            return Ok(());
        }
        let Some(b) = before else {
            let l = self.listed(path, Integrity::Unexpected, None, Some(now));
            self.unexpected.add(path, now.review(), || l);
            return Ok(());
        };
        let (Some(was), Some(is)) = (&b.meta, &now.meta) else {
            // It can be a directory: what cannot be looked at now has not lost anything, and what could not be looked
            // at then has nothing new.
            let g = if now.meta.is_none() {
                self.unlisted.set(b.n);
                now.content.err().unwrap_or(Gap::IoError)
            } else {
                self.unknown.set(b.n);
                Gap::NotInBaseline
            };
            self.last = None;
            self.say_unverifiable(path, g, Some(&b), Some(now));
            return Ok(());
        };
        if was.kind == Kind::Directory && is.kind == Kind::Directory {
            let closed = if (b.flags ^ now.flags) & MOUNT != 0 {
                self.moved.set(b.n);
                Some(Gap::MountChanged)
            } else if b.flags & LISTED == 0 && now.flags & LISTED != 0 {
                self.unknown.set(b.n);
                Some(Gap::DirectoryNotInBaseline)
            } else if b.flags & LISTED != 0 && now.flags & LISTED == 0 {
                self.unlisted.set(b.n);
                Some(Gap::DirectoryNotListed)
            } else {
                None
            };
            if let Some(g) = closed {
                self.last = None;
                self.say_unverifiable(path, g, Some(&b), Some(now));
                return Ok(());
            }
        }
        let (changed, gap) = changes(&b, was, is, now.content);
        if !changed.is_empty() {
            self.differs.set(b.n);
            let l = Listed { changed, reason: gap, ..self.listed(path, Integrity::Modified, Some(&b), Some(now)) };
            self.modified.add(path, now.review(), || l);
        } else if let Some(g) = gap {
            self.say_unverifiable(path, g, Some(&b), Some(now));
        } else {
            self.verified += 1;
            if now.review() {
                let l = self.listed(path, Integrity::Verified, Some(&b), Some(now));
                self.review.add(path, true, || l);
            }
        }
        Ok(())
    }

    /// The directory `path` was added; now it turned out that its content is not completely known.
    fn not_listed(&mut self, path: &[u8], reason: &Reason) -> Result<(), StateError> {
        let Some(b) = self.baseline.get(path)? else { return Ok(()) };
        self.unlisted.set(b.n);
        if !self.differs.has(b.n) {
            self.verified = self.verified.saturating_sub(1);
            self.say_unverifiable(path, gap(Some(reason)), Some(&b), None);
        }
        Ok(())
    }

    /// Whether an object that was not found in the directory `dir` is missing; the gap says why that is not known.
    fn absent(&self, dir: &[u8]) -> Result<Option<Gap>, StateError> {
        let mut at = Some(dir);
        while let Some(d) = at {
            if let Some(e) = self.baseline.get(d)?
                && self.seen.has(e.n)
            {
                return Ok(if self.moved.has(e.n) {
                    Some(Gap::MountChanged)
                } else if self.unknown.has(e.n) {
                    Some(Gap::DirectoryNotInBaseline)
                } else if self.unlisted.has(e.n) {
                    Some(Gap::DirectoryNotListed)
                } else {
                    None
                });
            }
            // Not found either: what is above it decides.
            at = parent(d);
        }
        Ok(Some(Gap::DirectoryNotListed))
    }

    fn finish(mut self, interrupted: bool, mut problem: Option<StateError>) -> Report {
        let mut r = Report::new("compared", &self.baseline.header, Some(self.baseline.seal.clone()), &self.directory);
        if problem.is_none() && !interrupted {
            problem = self.pass(&mut r).err();
        }
        if interrupted || problem.is_some() {
            r.not_reached = r.entries.saturating_sub(self.seen.count());
        }
        r.problem = problem.map(|e| e.message).or_else(|| interrupted.then(|| "the scan was stopped".into()));
        r.verified = self.verified;
        (r.verified_to_review, r.verified_to_review_total) = self.review.list();
        (r.modified_listed, r.modified) = self.modified.list();
        (r.unexpected_listed, r.unexpected) = self.unexpected.list();
        (r.missing_listed, r.missing) = self.missing.list();
        (r.unverifiable_listed, r.unverifiable) = self.unverifiable.list();
        r.complete = r.problem.is_none() && r.unverifiable == 0;
        r
    }

    /// What only the end shows: missing objects, and what was detected when the baseline was made.
    fn pass(&mut self, r: &mut Report) -> Result<(), StateError> {
        // The content of the unexpected files that will be listed.
        let mut contents: BTreeMap<String, Vec<(bool, Vec<u8>)>> = BTreeMap::new();
        for (key, l) in &self.unexpected.entries {
            if let Some(s) = l.now.as_ref().filter(|s| s.size.is_some_and(|n| n > 0)).and_then(|s| s.sha256.clone()) {
                contents.entry(s).or_default().push(key.clone());
            }
        }
        let mut last: Option<(Vec<u8>, Option<Gap>)> = None;
        // Taken out so that the comparison can be asked meanwhile.
        let (mut missing, mut unverifiable) = (std::mem::take(&mut self.missing), std::mem::take(&mut self.unverifiable));
        let mut same: Vec<((bool, Vec<u8>), PathName)> = Vec::new();
        let this = &*self;
        let done = this.baseline.each(|e| {
            if e.detection != NOTHING && r.detected_when_created.len() < LISTED_MAX {
                let detection = if e.detection == DETECTED { Detection::Detected } else { Detection::Suspicious };
                r.detected_when_created.push(Earlier { path: PathName::of(&full(&this.directory, &e.path)), detection });
            }
            if this.seen.has(e.n) {
                return Ok(());
            }
            let dir = parent(&e.path).unwrap_or_default();
            let why = match &last {
                Some((d, g)) if d == dir => *g,
                _ => this.absent(dir)?,
            };
            last = Some((dir.to_vec(), why));
            match why {
                Some(g) => {
                    let l = Listed { reason: Some(g), ..this.listed(&e.path, Integrity::Unverifiable, Some(&e), None) };
                    unverifiable.add(&e.path, false, || l);
                }
                None => {
                    let l = this.listed(&e.path, Integrity::Missing, Some(&e), None);
                    if e.meta.is_some_and(|m| m.kind == Kind::File)
                        && let Some(keys) = e.content.as_deref().and_then(|c| contents.remove(&hex(c)))
                    {
                        same.extend(keys.into_iter().map(|k| (k, l.path.clone())));
                    }
                    missing.add(&e.path, false, || l);
                }
            }
            Ok(())
        });
        (self.missing, self.unverifiable) = (missing, unverifiable);
        for (key, path) in same {
            if let Some(l) = self.unexpected.entries.get_mut(&key) {
                l.same_content_as = Some(path);
            }
        }
        done
    }
}

struct Create {
    writer: Writer,
    header: Header,
}

impl Create {
    fn add(&mut self, path: &[u8], now: &Now<'_>) -> Result<(), StateError> {
        let h = &mut self.header;
        *(match now.meta.map(|m| m.kind) {
            Some(Kind::File) => &mut h.files,
            Some(Kind::Directory) => &mut h.directories,
            Some(Kind::Link) => &mut h.links,
            Some(Kind::Other) | None => &mut h.other,
        }) += 1;
        h.incomplete += u64::from(now.meta.is_none() || now.content.is_err());
        let detection = match now.status {
            Some(DetectionStatus::Detected) => DETECTED,
            Some(DetectionStatus::Suspicious) => SUSPICIOUS,
            _ => NOTHING,
        };
        h.files_detected += u64::from(detection == DETECTED);
        h.files_suspicious += u64::from(detection == SUSPICIOUS);
        let content = now.content.ok().flatten().map(<[u8]>::to_vec);
        self.writer.add(&Entry { path: path.into(), n: 0, meta: now.meta, content, flags: now.flags, detection })
    }
}

enum Work {
    // Boxed: the two differ much in size.
    Create(Box<Create>),
    Compare(Box<Compare>),
}

/// A baseline that takes part in a scan.
pub struct Watch {
    work: Work,
    directory: PathBuf,
    /// The first error: nothing more is written or compared, the scan goes on.
    failed: Option<StateError>,
}

/// What the header of a new baseline says about its scan.
pub struct About<'a> {
    pub scan_id: &'a str,
    pub generation: Option<&'a str>,
    pub result: &'a str,
    pub created_at: String,
}

fn full(directory: &Path, path: &[u8]) -> PathBuf {
    if path.is_empty() { directory.to_path_buf() } else { directory.join(OsStr::from_bytes(path)) }
}

impl Watch {
    /// Before the scan of `directory`. `baselines`: where the files of the baselines are.
    pub fn new(wanted: Wanted, baselines: &Path, directory: &Path) -> Result<Self, StateError> {
        let work = match wanted {
            Wanted::Compare { baseline, .. } => {
                if crate::intel::baseline::directory(&baseline).as_deref() != Some(directory) {
                    return Err(StateError::prerequisite(format!(
                        "the baseline {} is for {}, which now leads to {}: nothing can be compared",
                        baseline.header.name,
                        baseline.header.directory,
                        directory.display()
                    )));
                }
                Work::Compare(Box::new(Compare::new(baseline, directory.into())))
            }
            Wanted::Create { name } => {
                if !std::fs::symlink_metadata(directory).is_ok_and(|m| m.is_dir()) {
                    return Err(StateError::prerequisite(format!("a baseline is made of a directory; {} is none", directory.display())));
                }
                if baselines.starts_with(directory) {
                    return Err(StateError::prerequisite(format!(
                        "{} contains the files of iMVScan itself, which change with every scan. Make one baseline for each site",
                        directory.display()
                    )));
                }
                let header = Header {
                    name: name.clone(),
                    directory: directory.to_string_lossy().into_owned(),
                    directory_hex: hex(directory.as_os_str().as_bytes()),
                    ..Default::default()
                };
                Work::Create(Box::new(Create { writer: Writer::new(baselines, &name)?, header }))
            }
        };
        Ok(Watch { work, directory: directory.into(), failed: None })
    }

    /// Everything that the scan finds; other events are nothing for a baseline.
    pub fn add(&mut self, e: &Event) {
        if self.failed.is_some() {
            return;
        }
        let done = match e {
            // Without content it is no regular file and comes as an object too.
            Event::File(r, Some(c)) => self.object(&r.path_bytes, &Now::file(r, c)),
            Event::File(_, None) | Event::Idle | Event::FuseEntered(_) => Ok(()),
            Event::Object(o) => self.object(o.path.as_os_str().as_bytes(), &Now::object(o)),
            Event::NotListed(path, reason) => {
                let p = below(&self.directory, path.as_os_str().as_bytes());
                match &mut self.work {
                    Work::Create(c) => c.writer.not_listed(p).map(|new| c.header.incomplete += u64::from(new)),
                    Work::Compare(c) => c.not_listed(p, reason),
                }
            }
        };
        self.failed = done.err();
    }

    fn object(&mut self, path: &[u8], now: &Now<'_>) -> Result<(), StateError> {
        let p = below(&self.directory, path);
        match &mut self.work {
            Work::Create(c) => c.add(p, now),
            Work::Compare(c) => c.add(p, now),
        }
    }

    /// The result of a comparison. A new baseline is given back: it needs the result of the scan ([`New::publish`]).
    pub fn finish(self, interrupted: bool) -> Finished {
        match self.work {
            Work::Compare(c) => Finished::Compared(Box::new(c.finish(interrupted, self.failed))),
            Work::Create(c) => Finished::New(New { create: c, directory: self.directory, interrupted, failed: self.failed }),
        }
    }
}

pub enum Finished {
    Compared(Box<Report>),
    New(New),
}

/// A baseline that was written, but is not published.
pub struct New {
    create: Box<Create>,
    directory: PathBuf,
    interrupted: bool,
    failed: Option<StateError>,
}

impl New {
    /// Seal the baseline, unless the scan was stopped or something could not be written. Then nothing is left of it. The
    /// error is an operational failure.
    pub fn publish(self, about: &About<'_>) -> (Report, Option<String>) {
        let Create { writer, mut header } = *self.create;
        header.scan_id = about.scan_id.into();
        header.generation = about.generation.map(str::to_string);
        header.result = about.result.into();
        header.created_at.clone_from(&about.created_at);
        header.engine_version = env!("CARGO_PKG_VERSION").into();
        let none = |why: &str| {
            let mut r = Report::new("not_created", &Header { created_at: String::new(), ..header.clone() }, None, &self.directory);
            r.complete = false;
            r.problem = Some(why.into());
            r
        };
        if self.interrupted {
            return (none("the scan was stopped before every object was reached"), None);
        }
        match self.failed.map_or_else(|| writer.finish(&header), Err) {
            Ok(f) => (Report::new("created", &header, Some(f.seal), &self.directory), None),
            Err(e) => (none(&e.message), Some(format!("the baseline {} was not made: {}", header.name, e.message))),
        }
    }
}

/// The path below the directory; empty for the directory itself.
fn below<'p>(directory: &Path, path: &'p [u8]) -> &'p [u8] {
    let p = path.strip_prefix(directory.as_os_str().as_bytes()).unwrap_or(path);
    p.strip_prefix(b"/").unwrap_or(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    const F: Kind = Kind::File;
    const D: Kind = Kind::Directory;

    fn meta(kind: Kind) -> Meta {
        Meta { kind, mode: if kind == D { 0o755 } else { 0o644 }, uid: 10, gid: 20, size: 5, mtime: (1_700_000_000, 0) }
    }

    fn file(content: &[u8; 32]) -> Now<'_> {
        Now { meta: Some(meta(F)), content: Ok(Some(content)), flags: 0, status: Some(DetectionStatus::NoDetection) }
    }

    fn dir(flags: u8) -> Now<'static> {
        Now { meta: Some(meta(D)), content: Ok(None), flags, status: None }
    }

    /// A baseline of these objects, then a comparison with those.
    fn compare(tag: &str, before: &[(&str, Now<'_>)], after: &[(&str, Now<'_>)], interrupted: bool) -> Report {
        let t = PrivateDir::new(tag);
        let site = t.join("site");
        std::fs::create_dir(&site).unwrap();
        let store = t.join("baselines");
        let mut w = Watch::new(Wanted::Create { name: "s".into() }, &store, &site).unwrap();
        for (p, n) in before {
            w.object(full(&site, p.as_bytes()).as_os_str().as_bytes(), n).unwrap();
        }
        let Finished::New(n) = w.finish(false) else { panic!("a new one") };
        let about = About { scan_id: "x", generation: None, result: "COMPLETE_NO_MATCH", created_at: "2026-01-01T00:00:00Z".into() };
        let (r, e) = n.publish(&about);
        assert_eq!((r.action, e), ("created", None));
        let baseline = Box::new(Baseline::open(&store, "s").unwrap());
        let mut w = Watch::new(Wanted::Compare { baseline, fail_on_change: false }, &store, &site).unwrap();
        for (p, n) in after {
            w.object(full(&site, p.as_bytes()).as_os_str().as_bytes(), n).unwrap();
        }
        let Finished::Compared(r) = w.finish(interrupted) else { panic!("a comparison") };
        *r
    }

    fn numbers(r: &Report) -> [u64; 5] {
        [r.verified, r.modified, r.unexpected, r.missing, r.unverifiable]
    }

    fn reasons(r: &Report) -> Vec<Gap> {
        r.unverifiable_listed.iter().map(|l| l.reason.unwrap()).collect()
    }

    #[test]
    fn every_kind_of_change_is_named_and_a_new_time_is_none() {
        let (a, b) = ([1; 32], [2; 32]);
        let with = |f: &dyn Fn(&mut Meta)| {
            let mut n = file(&a);
            f(n.meta.as_mut().unwrap());
            n
        };
        let cases: [(&str, Now<'_>, &[Change]); 7] = [
            ("time", with(&|m| m.mtime = (1, 1)), &[]),
            ("content", file(&b), &[Change::Content]),
            ("mode", with(&|m| m.mode = 0o4755), &[Change::Mode]),
            ("owner", with(&|m| m.uid = 0), &[Change::Owner]),
            ("group", with(&|m| m.gid = 0), &[Change::Group]),
            ("type", with(&|m| m.kind = Kind::Link), &[Change::Type]),
            ("size", Now { content: Err(Gap::PermissionDenied), ..with(&|m| m.size = 6) }, &[Change::Content]),
        ];
        for (tag, now, want) in cases {
            let r = compare(&format!("bl-{tag}"), &[("", dir(LISTED)), ("f", file(&a))], &[("", dir(LISTED)), ("f", now)], false);
            let changed = r.modified_listed.first().map(|l| l.changed.clone()).unwrap_or_default();
            assert_eq!((changed.as_slice(), r.complete), (want, true), "{tag}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_compared_is_unverifiable() {
        let a = [1; 32];
        for g in [Gap::ChangedDuringScan, Gap::PermissionDenied, Gap::NotReadCompletely] {
            let now = Now { content: Err(g), ..file(&a) };
            let r = compare("bl-gap", &[("", dir(LISTED)), ("f", file(&a))], &[("", dir(LISTED)), ("f", now)], false);
            assert_eq!((numbers(&r), reasons(&r), r.complete), ([1, 0, 0, 0, 1], vec![g], false));
            // The other way round: it could not be read for the baseline.
            let was = Now { content: Err(g), ..file(&a) };
            let r = compare("bl-gap", &[("", dir(LISTED)), ("f", was)], &[("", dir(LISTED)), ("f", file(&a))], false);
            assert_eq!((numbers(&r), reasons(&r), r.incomplete_entries), ([1, 0, 0, 0, 1], vec![Gap::NotInBaseline], 1));
        }
        // A size that differs while the file is written says nothing yet.
        let mut now = Now { content: Err(Gap::ChangedDuringScan), ..file(&a) };
        now.meta.as_mut().unwrap().size = 9;
        let r = compare("bl-gap", &[("", dir(LISTED)), ("f", file(&a))], &[("", dir(LISTED)), ("f", now)], false);
        assert_eq!(numbers(&r), [1, 0, 0, 0, 1]);
    }

    /// A mount that is gone, new, or not entered: nothing below it is missing or new.
    #[test]
    fn another_mount_makes_everything_below_unverifiable() {
        let (a, b) = ([1; 32], [2; 32]);
        let root = || ("", dir(LISTED));
        // It was a mount; now the empty directory below it is seen.
        let r = compare("bl-mount", &[root(), ("m", dir(LISTED | MOUNT)), ("m/f", file(&a))], &[root(), ("m", dir(LISTED))], false);
        assert_eq!((numbers(&r), reasons(&r)), ([1, 0, 0, 0, 2], vec![Gap::MountChanged; 2]));
        // It is a mount now, with other files.
        let after = [root(), ("m", dir(LISTED | MOUNT)), ("m/d", dir(LISTED)), ("m/d/new", file(&b)), ("m/f", file(&b))];
        let r = compare("bl-mount", &[root(), ("m", dir(LISTED)), ("m/f", file(&a))], &after, false);
        assert_eq!((numbers(&r), reasons(&r)), ([1, 0, 0, 0, 4], vec![Gap::MountChanged; 4]));
        // The directory itself.
        let r = compare("bl-mount", &[("", dir(LISTED | MOUNT)), ("f", file(&a))], &[root()], false);
        assert_eq!((numbers(&r), r.complete), ([0, 0, 0, 0, 2], false));
        // The same mount both times is compared.
        let same = || [root(), ("m", dir(LISTED | MOUNT)), ("m/f", file(&a))];
        let r = compare("bl-mount", &same(), &same(), false);
        assert_eq!((numbers(&r), r.complete), ([3, 0, 0, 0, 0], true));
    }

    #[test]
    fn a_directory_that_was_not_listed_hides_no_loss_and_invents_none() {
        let a = [1; 32];
        let tree = || [("", dir(LISTED)), ("d", dir(LISTED)), ("d/f", file(&a))];
        let r = compare("bl-list", &tree(), &[("", dir(LISTED)), ("d", dir(0))], false);
        assert_eq!((numbers(&r), reasons(&r)), ([1, 0, 0, 0, 2], vec![Gap::DirectoryNotListed; 2]));
        let r = compare("bl-list", &[("", dir(LISTED)), ("d", dir(0))], &tree(), false);
        assert_eq!((numbers(&r), reasons(&r)), ([1, 0, 0, 0, 2], vec![Gap::DirectoryNotInBaseline; 2]));
        // A whole directory is gone: all of it is missing, because what is above it was listed.
        let r = compare("bl-list", &tree(), &[("", dir(LISTED))], false);
        assert_eq!((numbers(&r), r.complete), ([1, 0, 0, 2, 0], true));
    }

    #[test]
    fn a_stopped_scan_reports_nothing_as_missing() {
        let a = [1; 32];
        let r = compare("bl-stop", &[("", dir(LISTED)), ("f", file(&a)), ("g", file(&a))], &[("", dir(LISTED)), ("f", file(&a))], true);
        assert_eq!((numbers(&r), r.not_reached, r.complete), ([2, 0, 0, 0, 0], 1, false));
        assert!(r.problem.is_some());
    }

    /// The lists are bounded, what is to be reviewed comes first, and the numbers are complete.
    #[test]
    fn long_lists_are_cut_after_the_files_to_review() {
        let a = [1; 32];
        let names: Vec<String> = (0..LISTED_MAX + 50).map(|i| format!("n{i:04}")).collect();
        let mut after: Vec<(&str, Now<'_>)> = vec![("", dir(LISTED))];
        after.extend(names.iter().map(|n| (n.as_str(), file(&a))));
        after.push(("zz", Now { status: Some(DetectionStatus::Detected), ..file(&a) }));
        let r = compare("bl-long", &[("", dir(LISTED))], &after, false);
        assert_eq!((r.unexpected, r.unexpected_listed.len()), (LISTED_MAX as u64 + 51, LISTED_MAX));
        assert!(r.unexpected_listed[0].path.path.ends_with("/zz") && r.unexpected_listed[1].path.path.ends_with("/n0000"));
    }

    #[test]
    fn the_name_in_reports_is_the_name_in_json() {
        for (g, id, _) in GAPS {
            assert_eq!(serde_json::to_value(g).unwrap(), *id);
        }
        let all = [Change::Type, Change::Content, Change::Target, Change::Mode, Change::Owner, Change::Group];
        assert_eq!(all.map(|c| serde_json::to_value(c).unwrap()).to_vec(), CHANGES);
    }
}
