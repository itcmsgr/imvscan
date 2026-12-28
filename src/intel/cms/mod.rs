// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Comparison of WordPress, Joomla, Drupal and PrestaShop with an official release given by the administrator (report-only)
// Implements: ADR-014, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — comparison and report
// =============================================================================
//! Comparison of WordPress, Joomla, Drupal and PrestaShop with an official release that the administrator has on
//! this machine (`scan --cms-reference`).
//!
//! Information only. A changed file is evidence that it differs, never a detection: nothing here
//! changes a verdict, the coverage, the result or the exit code. [`check`] runs once, after the scan
//! has decided all of them.
//!
//! The applications are found in the paths of the scan, so there is no second search. The files of
//! the program are then read again, one after the other, through the reader and under the budget of the scan
//! job, also those that the scan took from its cache. Symbolic links are not followed. A stop of the
//! job ends the comparison, and the report says so. What is kept is bounded by [`LISTED_PATHS`] and
//! its neighbours, also during the comparison: only the applications that the report will list keep
//! their lists ([`Kept`]). Every total is exact.
//!
//! PHP files outside the comparison are named by [`unassigned`].

pub mod layout;
pub mod names;
pub mod packages;
pub mod prestashop;
pub mod reference;
pub mod store;
mod trust;
pub mod unassigned;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Serialize;

use crate::filesystem::reader::{HashWant, ReadControl, ReadOutcome, candidate_now, read_candidate_with};
use crate::filesystem::walker::Candidate;
use crate::governor::{Counter, JobBudget};
use crate::intel::context::php_name;
use crate::intel::duplicates::PathName;
use crate::model::{DetectionStatus, Disposition, FileEntry, Reason};
use layout::{Cms, LAYOUTS, Layout, Remark, SHOP_OF_ANY_VERSION};
use names::NamesReport;
use packages::{Core, Packages};
use reference::{Files, Hash, Identity, Kind};
use store::Store;
use unassigned::{Collected, NotCompared, REPORT_PATHS, Rest, Unassigned, not_compared};

/// The explanation at the top of the block.
pub const NOTE: &str = "Integrity is not detection. VERIFIED means only that a file is equal to the reference named here; it is scanned \
     like any other file and can be detected. A difference is no detection: updates, translations and local changes also cause \
     differences. The comparison does not change the result or the exit code, and it is only as good as the reference";
/// Said of every reference that has MD5 checksums only.
pub const MD5_NOTE: &str = "MD5 only: good enough to find accidental changes, but no proof of security, because \
     another file with the same MD5 can be made on purpose";

/// Paths listed per application and kind of difference.
pub const LISTED_PATHS: usize = 100;
/// Bytes of all these paths of one application. The first of each list is always kept.
const LISTED_BYTES: usize = 128 << 10;
/// Applications listed; those with differences come first.
pub const LISTED_APPLICATIONS: usize = 100;
/// Applications examined in one scan.
pub const APPLICATIONS_MAX: usize = 10_000;
pub const REFERENCES_MAX: usize = 100;
const VERSION_FILE_MAX: usize = 1 << 20;

/// What the command asks for.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// List the applications, plugins and themes also without any reference (`--cms-integrity`).
    pub list: bool,
    /// Official releases to compare with (`--cms-reference`).
    pub references: Vec<PathBuf>,
    /// Directory with references for plugins and themes (`--cms-store`).
    pub store: Option<PathBuf>,
    /// Use the store and the references also for a site of the same owner. No option of the command sets
    /// this: it is for tests, which can only make files of one owner.
    pub same_owner: bool,
}

impl Options {
    /// Whether there is anything to do. Without it the scan has no block `cms_integrity`.
    pub fn wanted(&self) -> bool {
        self.list || !self.references.is_empty() || self.store.is_some()
    }
}

/// Why a file was not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    SymbolicLink,
    NotARegularFile,
    OtherFileSystem,
    PermissionDenied,
    ChangedWhileRead,
    NotReadCompletely,
    Stopped,
}

/// Every cause with its stable name.
pub const CAUSES: &[(Cause, &str)] = &[
    (Cause::SymbolicLink, "symbolic_link"),
    (Cause::NotARegularFile, "not_a_regular_file"),
    (Cause::OtherFileSystem, "other_file_system"),
    (Cause::PermissionDenied, "permission_denied"),
    (Cause::ChangedWhileRead, "changed_while_read"),
    (Cause::NotReadCompletely, "not_read_completely"),
    (Cause::Stopped, "stopped"),
];

impl Cause {
    fn of(r: &Reason) -> Cause {
        match r {
            Reason::Symlink => Cause::SymbolicLink,
            Reason::NotRegularFile(_) => Cause::NotARegularFile,
            Reason::OtherMount | Reason::PseudoFilesystem(_) | Reason::NetworkFilesystem(_) => Cause::OtherFileSystem,
            Reason::PermissionDenied => Cause::PermissionDenied,
            Reason::ChangedDuringScan => Cause::ChangedWhileRead,
            _ => Cause::NotReadCompletely,
        }
    }

    fn text(self) -> String {
        match self {
            Cause::Stopped => "the scan was stopped or its time limit passed".into(),
            c => CAUSES.iter().find(|(x, _)| *x == c).map_or("unknown", |(_, n)| n).replace('_', " "),
        }
    }
}

/// What the comparison with a reference says about a file, or about the program files of an application.
/// It is no detection, and no detection depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Integrity {
    /// Equal to the reference that the report names. Says nothing about what the file does.
    Verified,
    /// Different from the reference. An application: at least one file differs, is missing or unexpected.
    Modified,
    /// The reference does not have it.
    Unexpected,
    Missing,
    /// There is no reference for it, or it could not be compared.
    Unverifiable,
}

/// Every integrity status with its name in reports.
pub const INTEGRITY: &[(Integrity, &str)] = &[
    (Integrity::Verified, "VERIFIED"),
    (Integrity::Modified, "MODIFIED"),
    (Integrity::Unexpected, "UNEXPECTED"),
    (Integrity::Missing, "MISSING"),
    (Integrity::Unverifiable, "UNVERIFIABLE"),
];

/// What the scan says about the same file. It is decided before the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Detection {
    Detected,
    /// No rule matched, and the PHP analysis has a strong finding.
    Suspicious,
    /// The harmless EICAR test file: neither detected nor suspicious.
    TestFile,
    NoDetection,
    /// Not or not completely scanned.
    NotScanned,
    Error,
}

/// Every detection status with its name in reports.
pub const DETECTION: &[(Detection, &str)] = &[
    (Detection::Detected, "DETECTED"),
    (Detection::Suspicious, "SUSPICIOUS"),
    (Detection::TestFile, "TEST_FILE"),
    (Detection::NoDetection, "NO_DETECTION"),
    (Detection::NotScanned, "NOT_SCANNED"),
    (Detection::Error, "ERROR"),
];

impl Detection {
    fn of(f: &FileEntry) -> Detection {
        f.status.into()
    }
}

impl From<DetectionStatus> for Detection {
    fn from(s: DetectionStatus) -> Self {
        match s {
            DetectionStatus::Detected => Detection::Detected,
            DetectionStatus::Suspicious => Detection::Suspicious,
            DetectionStatus::TestFile => Detection::TestFile,
            DetectionStatus::NoDetection => Detection::NoDetection,
            DetectionStatus::NotScanned => Detection::NotScanned,
            DetectionStatus::Error => Detection::Error,
        }
    }
}

/// How many files the scan names, whatever the comparison says about them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Hits {
    /// Files in which a rule matched.
    pub detected: u64,
    /// Files without a rule match in which the PHP analysis has a strong finding.
    pub suspicious: u64,
}

impl Hits {
    fn add(&mut self, f: &FileEntry) {
        self.detected += u64::from(Detection::of(f) == Detection::Detected);
        self.suspicious += u64::from(Detection::of(f) == Detection::Suspicious);
    }

    fn any(self) -> bool {
        self.detected + self.suspicious > 0
    }
}

/// Why the program files of an application are [`Integrity::Unverifiable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    /// No difference was found, but not every file could be compared.
    Incomplete,
    /// There is no reference for this version: no statement.
    NoReference,
    /// Nothing was compared for another reason: no statement.
    NotCompared,
}

pub const GAPS: &[(Gap, &str)] = &[(Gap::Incomplete, "incomplete"), (Gap::NoReference, "no_reference"), (Gap::NotCompared, "not_compared")];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Use {
    Used,
    /// The scan found no application of this version.
    NotNeeded,
    /// It was valid before the scan and changed since, or the job was stopped.
    Unusable,
}

#[derive(Debug, Serialize)]
pub struct ReferenceReport {
    #[serde(flatten)]
    pub path: PathName,
    pub status: Use,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<Cms>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The language that a WordPress release names; none for English (US).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<Hash>,
    /// Why it was not used, or what its checksums cannot show.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Totals {
    pub files_verified: u64,
    pub files_modified: u64,
    pub files_missing: u64,
    pub files_unexpected: u64,
    pub files_unverifiable: u64,
}

impl Totals {
    fn add(&mut self, t: &Totals) {
        self.files_verified += t.files_verified;
        self.files_modified += t.files_modified;
        self.files_missing += t.files_missing;
        self.files_unexpected += t.files_unexpected;
        self.files_unverifiable += t.files_unverifiable;
    }

    fn differences(&self) -> u64 {
        self.files_modified + self.files_missing + self.files_unexpected
    }
}

/// A listed file with both statements about it.
#[derive(Debug, Serialize)]
pub struct Listed {
    #[serde(flatten)]
    pub path: PathName,
    pub integrity: Integrity,
    /// None for a file that is not there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detection: Option<Detection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remark: Option<Remark>,
    /// What the header of a must-use plugin or a drop-in states.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Why its content could not be compared or examined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Cause>,
}

impl Listed {
    fn new(path: &[u8], integrity: Integrity, file: Option<&FileEntry>, reason: Option<Cause>) -> Listed {
        Listed {
            path: PathName::new(path),
            integrity,
            detection: file.map(Detection::of),
            remark: None,
            title: None,
            version: None,
            reason,
        }
    }
}

/// One application. The lists hold at most [`LISTED_PATHS`] paths each; the totals count all.
#[derive(Debug, Serialize)]
pub struct Application {
    #[serde(flatten)]
    pub path: PathName,
    pub application: Cms,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The language that WordPress names; none for English (US).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Of the program files only: see `unassigned_php` for files in other places.
    pub integrity: Integrity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity_gap: Option<Gap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The reference that it was compared with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<PathName>,
    /// What probably causes some of the differences. They are listed all the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probable_cause: Option<String>,
    /// The hash of the comparison.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<Hash>,
    #[serde(flatten)]
    pub totals: Totals,
    /// Files equal to the reference that are detected or suspicious: VERIFIED does not hide that.
    pub verified_to_review_total: u64,
    pub verified_to_review: Vec<Listed>,
    pub modified: Vec<Listed>,
    pub missing: Vec<Listed>,
    pub unexpected: Vec<Listed>,
    pub unverifiable: Vec<Listed>,
    /// Only for an application that was compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unassigned_php: Option<Unassigned>,
    /// Only for an application that was not compared, although the scan was complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub php_not_compared: Option<NotCompared>,
    /// Only for WordPress, if the scan was complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packages: Option<Packages>,
}

/// The block `cms_integrity` of the scan report.
#[derive(Debug, Serialize)]
pub struct Report {
    pub note: &'static str,
    /// The scan reached every file, and every application that was found was compared completely.
    pub complete: bool,
    pub references: Vec<ReferenceReport>,
    /// The directory with references for plugins and themes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<PathName>,
    /// The lists of all names of the publisher that were used.
    pub publisher_names: Vec<NamesReport>,
    pub applications_found: u64,
    pub applications_verified: u64,
    pub applications_modified: u64,
    /// The sum of the next three.
    pub applications_unverifiable: u64,
    pub applications_incomplete: u64,
    pub applications_without_reference: u64,
    pub applications_not_compared: u64,
    #[serde(flatten)]
    pub totals: Totals,
    /// PHP files outside the comparison, in all applications: see [`Unassigned::php_files`].
    pub unassigned_php_files: u64,
    /// PHP files of the applications that were not compared.
    pub php_files_not_compared: u64,
    /// Plugins and themes in all applications.
    pub packages_found: u64,
    pub packages_verified: u64,
    pub packages_modified: u64,
    pub packages_unverifiable: u64,
    /// What this comparison read, in addition to the scan; the reference is included.
    pub files_read: u64,
    pub bytes_read: u64,
    pub applications: Vec<Application>,
    pub applications_omitted: u64,
}

/// Reads files under the budget of the job and counts what it reads.
struct Reader<'j> {
    job: &'j JobBudget,
    body: Vec<u8>,
    files: u64,
    bytes: u64,
}

impl Reader<'_> {
    /// Read the whole file. Up to "keep" bytes stay in [`Reader::body`].
    fn read(&mut self, c: Result<Candidate, Reason>, keep: usize, want: HashWant) -> Result<ReadOutcome, Cause> {
        self.body.clear();
        let _permit = self.job.worker_permit().map_err(|_| Cause::Stopped)?;
        let c = c.map_err(|r| Cause::of(&r))?;
        let object = self.job.open_object().map_err(|_| Cause::NotReadCompletely)?;
        let ctl = ReadControl { object: Some(&object), known: None, hole_budget: self.job.policy().hole_budget() };
        let out = read_candidate_with(&c, keep, |_| want, &mut self.body, &ctl);
        let bytes = out.as_ref().map_or_else(|(_, n)| *n, |o| o.bytes_read);
        self.files += 1;
        self.bytes += bytes;
        object.record(Counter::BytesReread, bytes);
        let out = out.map_err(|(r, _)| Cause::of(&r))?;
        if out.reasons.contains(&Reason::ChangedDuringScan) {
            return Err(Cause::ChangedWhileRead);
        }
        let finished = if want.any() { !out.reasons.contains(&Reason::HashIncomplete) } else { out.body_complete };
        match finished {
            true => Ok(out),
            false if self.job.stop_reason().is_some() => Err(Cause::Stopped),
            false => Err(Cause::NotReadCompletely),
        }
    }

    fn body(&self) -> &[u8] {
        &self.body
    }
}

fn path(b: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(b))
}

/// Check the references before the scan starts: the first one that does not exist, cannot be read or is
/// damaged is an error. A reference for another application or version is valid. A stop of the job is no
/// statement about a reference: the scan that follows reports it.
/// "roots": what will be scanned.
pub fn verify(options: &Options, roots: &[PathBuf], now: SystemTime, job: &JobBudget) -> Result<(), String> {
    let references = &options.references;
    if references.len() > REFERENCES_MAX {
        return Err(format!("--cms-reference: more than {REFERENCES_MAX} references"));
    }
    if let Some(s) = &options.store {
        store::verify(s, roots, options.same_owner, now, &|| job.stop_reason().is_some())
            .map_err(|e| format!("--cms-store {}: {e}", s.display()))?;
    }
    let mut reader = Reader { job, body: Vec::new(), files: 0, bytes: 0 };
    for r in references {
        let trusted = trust::check("reference", r, roots, options.same_owner, &|| job.stop_reason().is_some());
        let checked = trusted.and_then(|()| reference::verify(r, &mut reader));
        if job.stop_reason().is_some() {
            return Ok(());
        }
        checked.map_err(|e| format!("--cms-reference {}: {e}", r.display()))?;
    }
    Ok(())
}

/// Compare the applications among "files", the results of the whole scan of "roots", with the
/// references. "interrupted": the scan did not reach every file.
pub fn check(files: &[FileEntry], roots: &[PathBuf], options: &Options, now: SystemTime, job: &JobBudget, interrupted: bool) -> Report {
    let references = &options.references;
    let mut reader = Reader { job, body: Vec::new(), files: 0, bytes: 0 };
    let mut found: Vec<&FileEntry> = files.iter().collect();
    found.sort_unstable_by(|a, b| a.path_bytes.cmp(&b.path_bytes));
    let (mut applications, over) = find(&found, roots, &mut reader);
    let directories: BTreeSet<&[u8]> = applications.iter().map(|a| a.root).collect();

    let identities: Vec<Result<Identity, String>> = references.iter().map(|r| reference::identify(r, &mut reader)).collect();
    let mut reports = Vec::new();
    let mut kept = Kept::default();
    // It was checked before the scan. If it cannot be opened now, every package says why it has no reference.
    let store = options.store.as_ref().map(|s| Store::open(s, options.same_owner).and_then(|s| s.with_names(now)));
    // The strongest hash first; one reference is in memory at a time.
    let mut order: Vec<usize> = (0..references.len()).collect();
    order.sort_by_key(|i| std::cmp::Reverse(identities.get(*i).and_then(|r| r.as_ref().ok()).map(|id| id.hash)));
    for i in order {
        let (Some(given), Some(id)) = (references.get(i), identities.get(i)) else { continue };
        let (status, note) = match id {
            Err(e) => (Use::Unusable, Some(e.clone())),
            Ok(id) if interrupted => (Use::NotNeeded, (id.hash == Hash::Md5).then(|| MD5_NOTE.to_string())),
            Ok(id) => match compare_all(
                (&mut applications, &mut kept),
                &found,
                &directories,
                (given, options.same_owner),
                (id, &identities),
                store.as_ref(),
                &mut reader,
            ) {
                Ok(n) => (if n > 0 { Use::Used } else { Use::NotNeeded }, (id.hash == Hash::Md5).then(|| MD5_NOTE.to_string())),
                Err(e) => (Use::Unusable, Some(e)),
            },
        };
        let id = id.as_ref().ok();
        reports.push((
            i,
            ReferenceReport {
                path: PathName::new(given.as_os_str().as_bytes()),
                status,
                kind: id.map(|x| x.kind),
                application: id.and_then(Identity::layout).map(|l| l.cms),
                version: id.map(|x| x.version.clone()),
                language: id.and_then(|x| x.language.clone()),
                hash: id.map(|x| x.hash),
                note,
            },
        ));
    }
    for a in applications.iter_mut().filter(|a| a.result.is_none() && a.version.is_ok()) {
        if let Some(why) = a.refused.take() {
            a.version = Err(why);
        }
    }
    if !interrupted {
        for i in 0..applications.len() {
            let Some(a) = applications.get_mut(i).filter(|a| a.packages.is_none()) else { continue };
            let Some(layout) = LAYOUTS.get(a.layout).filter(|l| !l.extensions.is_empty()) else { continue };
            a.packages = Some(packages::collect(a.root, layout, inside(&found, a.root), (None, store.as_ref()), &mut reader));
            keep(&mut applications, &mut kept, i);
        }
    }
    reports.sort_by_key(|(i, _)| *i);
    let reports = reports.into_iter().map(|(_, r)| r).collect();
    let none = match (interrupted, job.stop_reason()) {
        (true, _) => Some("the scan did not reach every file".to_string()),
        (false, Some(_)) => Some(Cause::Stopped.text()),
        (false, None) => None,
    };
    // A scan or comparison that ended early makes no statement about the files that it did not compare.
    let places: Vec<_> = if none.is_some() { Vec::new() } else { applications.iter().filter_map(Found::place).collect() };
    let rest = not_compared(&places, &found);
    let mut r = summarise(applications, rest, none.as_deref(), &reader);
    let names = store.iter().flatten().flat_map(|s| &s.names);
    r.publisher_names = names.map(|n| n.report.clone()).collect();
    r.references = reports;
    r.store = options.store.as_ref().map(|s| PathName::new(s.as_os_str().as_bytes()));
    r.applications_found += over;
    r.applications_unverifiable += over;
    r.applications_not_compared += over;
    // An application that the scan did not reach is not among those found.
    r.complete &= !interrupted && over == 0;
    r
}

/// Take the application "i" among those that keep their lists.
fn keep(applications: &mut [Found<'_>], kept: &mut Kept, i: usize) {
    let out = applications.get(i).and_then(|a| kept.add(a.rank(i)));
    let Some(a) = out.and_then(|o| applications.get_mut(o)) else { return };
    if let Some((_, c)) = &mut a.result {
        c.files.forget();
        c.unassigned.forget();
    }
    if let Some(p) = &mut a.packages {
        p.forget();
    }
}

type Finished<'f> = (Application, Option<Collected<'f>>, Option<Rest<'f>>);

/// The place of an application in the report: those with differences first, then those with more PHP
/// files outside the comparison.
type Rank = (bool, Reverse<u64>, usize);

/// The applications that keep their lists: the first [`LISTED_APPLICATIONS`] in the order of the report
/// so far. All others are only counted, so many broken copies need no more memory than these.
#[derive(Default)]
struct Kept(BTreeSet<Rank>);

impl Kept {
    /// Take one more; the application that falls out of the report for it, if there is one.
    fn add(&mut self, rank: Rank) -> Option<usize> {
        self.0.insert(rank);
        if self.0.len() > LISTED_APPLICATIONS { self.0.pop_last().map(|(_, _, i)| i) } else { None }
    }
}

fn summarise(applications: Vec<Found<'_>>, mut rest: BTreeMap<usize, Rest<'_>>, stopped: Option<&str>, reader: &Reader<'_>) -> Report {
    let mut r = Report {
        note: NOTE,
        complete: true,
        references: Vec::new(),
        store: None,
        publisher_names: Vec::new(),
        applications_found: applications.len() as u64,
        applications_verified: 0,
        applications_modified: 0,
        applications_unverifiable: 0,
        applications_incomplete: 0,
        applications_without_reference: 0,
        applications_not_compared: 0,
        totals: Totals::default(),
        unassigned_php_files: 0,
        php_files_not_compared: 0,
        packages_found: 0,
        packages_verified: 0,
        packages_modified: 0,
        packages_unverifiable: 0,
        files_read: reader.files,
        bytes_read: reader.bytes,
        applications: Vec::new(),
        applications_omitted: applications.len().saturating_sub(LISTED_APPLICATIONS) as u64,
    };
    let mut listed: BTreeMap<Rank, Finished<'_>> = BTreeMap::new();
    for (i, a) in applications.into_iter().enumerate() {
        let rank = a.rank(i);
        let (a, c) = a.finish(stopped);
        let rest = rest.remove(&i);
        match a.integrity {
            Integrity::Verified => r.applications_verified += 1,
            Integrity::Modified => r.applications_modified += 1,
            _ => r.applications_unverifiable += 1,
        }
        match a.integrity_gap {
            Some(Gap::Incomplete) => r.applications_incomplete += 1,
            Some(Gap::NoReference) => r.applications_without_reference += 1,
            Some(Gap::NotCompared) => r.applications_not_compared += 1,
            None => {}
        }
        r.totals.add(&a.totals);
        let php_files = c.as_ref().map_or(0, Collected::php_files);
        r.unassigned_php_files += php_files;
        r.php_files_not_compared += rest.as_ref().map_or(0, |x| x.report.php_files);
        r.complete &= a.integrity != Integrity::Unverifiable && a.totals.files_unverifiable == 0;
        r.complete &= c.as_ref().is_none_or(Collected::complete);
        if let Some(p) = &a.packages {
            r.packages_found += p.found;
            r.packages_verified += p.verified;
            r.packages_modified += p.modified;
            r.packages_unverifiable += p.unverifiable;
            r.complete &= p.unverifiable == 0;
        }
        listed.insert(rank, (a, c, rest));
        if listed.len() > LISTED_APPLICATIONS {
            listed.pop_last();
        }
    }
    // Every application has the same share of the paths; what one does not need is left to the next ones.
    let (mut paths, mut left) = (REPORT_PATHS, listed.len());
    for (mut a, c, rest) in listed.into_values() {
        if let Some((unassigned, used)) = c.map(|c| c.report(paths / left.max(1))) {
            a.unassigned_php = Some(unassigned);
            paths = paths.saturating_sub(used);
        }
        a.php_not_compared = rest.map(Rest::report);
        left = left.saturating_sub(1);
        r.applications.push(a);
    }
    r
}

/// An application among the files of the scan.
struct Found<'f> {
    root: &'f [u8],
    /// Its place in [`LAYOUTS`].
    layout: usize,
    cms: Cms,
    version: Result<String, String>,
    language: Option<String>,
    /// Why a reference for this version was not used.
    refused: Option<String>,
    result: Option<(Hash, Box<Compared<'f>>)>,
    packages: Option<packages::Collected>,
}

struct Compared<'f> {
    files: Differences,
    reference: PathName,
    probable_cause: Option<String>,
    unassigned: Collected<'f>,
}

/// What a comparison found: exact totals and bounded lists.
#[derive(Default)]
struct Differences {
    totals: Totals,
    verified_to_review_total: u64,
    verified_to_review: Vec<Listed>,
    modified: Vec<Listed>,
    missing: Vec<Listed>,
    unexpected: Vec<Listed>,
    unverifiable: Vec<Listed>,
    /// Paths of each list.
    max: usize,
    /// Bytes of all listed paths.
    bytes: usize,
}

impl Differences {
    fn new(max: usize) -> Self {
        Differences { max, ..Differences::default() }
    }

    /// List a file and count it. A verified file is listed only if it is detected or suspicious.
    fn add(&mut self, path: &[u8], integrity: Integrity, file: Option<&FileEntry>, reason: Option<Cause>) {
        let t = &mut self.totals;
        let (list, total) = match integrity {
            Integrity::Verified => {
                t.files_verified += 1;
                if !file.is_some_and(FileEntry::needs_review) {
                    return;
                }
                (&mut self.verified_to_review, &mut self.verified_to_review_total)
            }
            Integrity::Modified => (&mut self.modified, &mut t.files_modified),
            Integrity::Missing => (&mut self.missing, &mut t.files_missing),
            Integrity::Unexpected => (&mut self.unexpected, &mut t.files_unexpected),
            Integrity::Unverifiable => (&mut self.unverifiable, &mut t.files_unverifiable),
        };
        *total += 1;
        if list.is_empty() || (list.len() < self.max && self.bytes + path.len() <= LISTED_BYTES) {
            self.bytes += path.len();
            list.push(Listed::new(path, integrity, file, reason));
        }
    }

    /// A file of the release outside the comparison that is equal: listed if it is detected or suspicious, but not
    /// counted among the program files.
    fn add_other_verified(&mut self, f: &FileEntry) {
        self.add(&f.path_bytes, Integrity::Verified, Some(f), None);
        self.totals.files_verified -= 1;
    }

    /// Drop everything but the totals.
    fn forget(&mut self) {
        *self = Differences { totals: self.totals, verified_to_review_total: self.verified_to_review_total, ..Differences::default() };
    }
}

fn index(found: &[&FileEntry], path: &[u8]) -> Option<usize> {
    found.binary_search_by(|f| f.path_bytes.as_slice().cmp(path)).ok()
}

/// The applications in path order, and how many more there are than [`APPLICATIONS_MAX`].
fn find<'f>(found: &[&'f FileEntry], roots: &[PathBuf], reader: &mut Reader<'_>) -> (Vec<Found<'f>>, u64) {
    let (mut v, mut over) = (Vec::new(), 0);
    let shop = LAYOUTS.iter().enumerate().filter(|(_, l)| l.cms == Cms::Prestashop);
    let known = LAYOUTS.iter().enumerate().map(|(i, l)| (i, l, (l.version_file, l.also), false));
    let known: Vec<_> = known.chain(shop.map(|(i, l)| (i, l, SHOP_OF_ANY_VERSION, true))).collect();
    for f in found {
        for (layout, l, (file, also), any_version) in known.iter().copied() {
            let Some(root) = f.path_bytes.strip_suffix(file.as_bytes()).and_then(|r| r.strip_suffix(b"/")) else { continue };
            let there = |file: &&str| index(found, &[root, b"/", file.as_bytes()].concat()).is_some();
            if !also.iter().all(there) || (any_version && there(&l.version_file)) {
                continue;
            }
            if v.len() >= APPLICATIONS_MAX {
                over += 1;
                continue;
            }
            let version = if any_version {
                Err(format!(
                    "its version is not recognised: {} is missing, as in every PrestaShop before 8.1. Only 8.1 and later can be compared",
                    l.version_file
                ))
            } else if roots.iter().any(|r| path(root).starts_with(r)) || root.is_empty() {
                version(f, l, reader)
            } else {
                Err("the scan covered only a part of it; scan its whole directory".into())
            };
            let language = version.as_ref().ok().and_then(|_| l.language_of(reader.body()));
            v.push(Found { root, layout, cms: l.cms, version, language, refused: None, result: None, packages: None });
        }
    }
    v.sort_by(|a, b| a.root.cmp(b.root));
    (v, over)
}

fn version(f: &FileEntry, l: &Layout, reader: &mut Reader<'_>) -> Result<String, String> {
    let read = match f.reasons.first() {
        Some(r) if f.disposition == Disposition::Skipped && *r != Reason::OwnRuleFile => Err(Cause::of(r)),
        _ => reader.read(candidate_now(path(&f.path_bytes)), VERSION_FILE_MAX, HashWant::default()),
    };
    match read {
        Ok(_) => l.version_of(reader.body()).ok_or_else(|| format!("{} does not state a version", l.version_file)),
        Err(c) => Err(format!("{} could not be read: {}", l.version_file, c.text())),
    }
}

/// Compare every application of this release that has no result yet. Returns how many there were.
/// One in another language waits for the reference in its language, if there is one among "all".
fn compare_all<'f>(
    (applications, kept): (&mut [Found<'f>], &mut Kept),
    found: &[&'f FileEntry],
    roots: &BTreeSet<&'f [u8]>,
    (given, same_owner): (&Path, bool),
    (id, all): (&Identity, &[Result<Identity, String>]),
    store: Option<&Result<Store, String>>,
    reader: &mut Reader<'_>,
) -> Result<usize, String> {
    let Some(layout) = id.layout() else { return Ok(0) };
    let mut files: Option<Files> = None;
    let mut n = 0;
    for i in 0..applications.len() {
        let Some(a) = applications.get_mut(i) else { break };
        if a.result.is_some() || a.layout != id.layout || a.version.as_ref() != Ok(&id.version) {
            continue;
        }
        let own_language = |o: &Identity| o.layout == id.layout && o.version == id.version && o.language == a.language;
        if id.language != a.language && all.iter().flatten().any(own_language) {
            continue;
        }
        if id.root.as_deref() == Some(path(a.root)) {
            a.version = Err("this directory is the reference itself".into());
            continue;
        }
        if !same_owner {
            // Checked before the scan for the scanned paths, but a site below them can have another owner.
            let site = path(if a.root.is_empty() { b"/" } else { a.root });
            a.refused = trust::same_owner_as("reference", trust::meta(given)?.uid, site);
            if a.refused.is_some() {
                continue;
            }
        }
        if files.is_none() {
            files = Some(reference::load(given, id, reader)?);
        }
        if let Some(files) = &mut files {
            let mut admin = None;
            if layout.cms == Cms::Prestashop {
                match prestashop::admin_directory(&[a.root, b"/"].concat(), inside(found, a.root), files) {
                    Ok(d) => admin = d,
                    Err(why) => {
                        a.version = Err(why);
                        continue;
                    }
                }
            }
            if let Some(d) = admin {
                prestashop::rename_admin(files, d, false);
            }
            let mut c = compare((a.root, given), (layout, admin), files, id.hash, (found, roots), reader);
            if let Some(d) = admin {
                prestashop::rename_admin(files, d, true);
            }
            c.probable_cause = match layout.cms {
                Cms::Prestashop => prestashop::other_edition(a.root, files, id.hash, reader),
                _ => other_language(a, layout, id, files, reader),
            };
            a.result = Some((id.hash, Box::new(c)));
            if !layout.extensions.is_empty() {
                let core = Core { given, root: id.root.as_deref(), files, hash: id.hash };
                a.packages = Some(packages::collect(a.root, layout, inside(found, a.root), (Some(core), store), reader));
            }
            n += 1;
            keep(applications, kept, i);
        }
    }
    Ok(n)
}

/// Says so if the version file differs and the reference is for another language than the application.
/// Whether the language is all that differs in that file is computed, not assumed: a release in another
/// language than English (US) has one more line at the end.
fn other_language(a: &Found<'_>, layout: &Layout, id: &Identity, files: &Files, reader: &mut Reader<'_>) -> Option<String> {
    if id.language == a.language {
        return None;
    }
    let expected = files.digest(layout.version_file.as_bytes())?;
    let file = [a.root, b"/", layout.version_file.as_bytes()].concat();
    reader.read(candidate_now(path(&file)), VERSION_FILE_MAX, HashWant::default()).ok()?;
    if id.hash.digest(reader.body())? == expected {
        return None;
    }
    let line = |l: &Option<String>| l.as_ref().map_or(String::new(), |l| format!("\n$wp_local_package = '{l}';\n"));
    let without = reader.body().strip_suffix(line(&a.language).as_bytes());
    let only = without.and_then(|b| id.hash.digest(&[b, line(&id.language).as_bytes()].concat())) == Some(expected);
    let named = |l: &Option<String>| l.clone().unwrap_or_else(|| "none (English, US)".into());
    Some(format!(
        "the reference is for another language. Language named by the site: {}; by the reference: {}. {} {}. \
         wp-config-sample.php can differ for the same reason; do not assume it for other files. Compare with the release in the language of the site",
        named(&a.language),
        named(&id.language),
        layout.version_file,
        if only { "differs only in the line with the language" } else { "has other differences too" }
    ))
}

/// The results of the scan below the directory "root".
fn inside<'a, 'f>(found: &'a [&'f FileEntry], root: &[u8]) -> &'a [&'f FileEntry] {
    let base = [root, b"/"].concat();
    let here = found.get(found.partition_point(|f| f.path_bytes < base)..).unwrap_or_default();
    here.get(..here.partition_point(|f| f.path_bytes.starts_with(&base))).unwrap_or_default()
}

/// Whether the scan saw a regular file.
fn regular(f: &FileEntry) -> bool {
    f.disposition == Disposition::Scanned || f.reasons.contains(&Reason::OwnRuleFile)
}

/// Compare the files "here" below "base" with every file of the reference. "php_first": the lists begin
/// with PHP files.
fn compare_files(
    base: &[u8],
    here: &[&FileEntry],
    reference: &Files,
    hash: Hash,
    php_first: bool,
    files: &mut Differences,
    reader: &mut Reader<'_>,
) {
    // What the scan did not enter or read: below it nothing can be called missing.
    let closed: BTreeSet<&[u8]> =
        here.iter().filter(|f| f.disposition != Disposition::Scanned).filter_map(|f| f.path_bytes.get(base.len()..)).collect();
    let order: &[Option<bool>] = if php_first { &[Some(true), Some(false)] } else { &[None] };
    let names = order.iter().flat_map(|php| reference.iter().filter(move |(n, _)| php.is_none_or(|p| php_name(n) == p)));
    for (name, expected) in names {
        let full = [base, name].concat();
        let Some(f) = index(here, &full).and_then(|i| here.get(i)) else {
            let above = path(name).ancestors().skip(1).map(|p| p.as_os_str().as_bytes()).find(|p| closed.contains(*p));
            match above.and_then(|p| index(here, &[base, p].concat())).and_then(|i| here.get(i)) {
                Some(dir) => {
                    let why = dir.reasons.first().map_or(Cause::NotReadCompletely, Cause::of);
                    files.add(&full, Integrity::Unverifiable, None, Some(why));
                }
                None => files.add(&full, Integrity::Missing, None, None),
            }
            continue;
        };
        let skipped = f.reasons.first().filter(|x| f.disposition == Disposition::Skipped && **x != Reason::OwnRuleFile);
        let (Some(_), None) = (expected, skipped) else {
            files.add(&full, Integrity::Unverifiable, Some(f), Some(skipped.map_or(Cause::NotARegularFile, Cause::of)));
            continue;
        };
        let (integrity, reason) = match reader.read(candidate_now(path(&full)), 0, hash.want()).map(|o| hash.of(&o.digests)) {
            Ok(Some(d)) if reference.accepts(name, &d) => (Integrity::Verified, None),
            Ok(Some(_)) => (Integrity::Modified, None),
            Ok(None) => (Integrity::Unverifiable, Some(Cause::NotReadCompletely)),
            Err(c) => (Integrity::Unverifiable, Some(c)),
        };
        files.add(&full, integrity, Some(f), reason);
    }
}

/// "admin": the administration directory of a PrestaShop, whose files the reference has under this name.
fn compare<'f>(
    (root, given): (&[u8], &Path),
    (layout, admin): (&'static Layout, Option<&[u8]>),
    reference: &Files,
    hash: Hash,
    (found, roots): (&[&'f FileEntry], &BTreeSet<&'f [u8]>),
    reader: &mut Reader<'_>,
) -> Compared<'f> {
    let mut r = Compared {
        files: Differences::new(LISTED_PATHS),
        reference: PathName::new(given.as_os_str().as_bytes()),
        probable_cause: None,
        unassigned: Collected::new(root, layout, roots),
    };
    let base = [root, b"/"].concat();
    let here = inside(found, root);
    let files = &mut r.files;
    compare_files(&base, here, reference, hash, false, files, reader);
    let known = |d: &[u8]| reference.has_directory(d);
    for f in here {
        let name = f.path_bytes.get(base.len()..).unwrap_or_default();
        if reference.contains(name) || known(name) {
            continue;
        }
        let program = prestashop::in_release(name, admin);
        if program.is_some_and(|p| layout.is_additional(&p, regular(f), &known)) {
            files.add(&f.path_bytes, Integrity::Unexpected, Some(f), None);
        } else if r.unassigned.add(f, (reference, hash), reader) {
            files.add_other_verified(f);
        }
    }
    r.unassigned.finish();
    r
}

impl<'f> Found<'f> {
    /// "i": its place among all applications.
    fn rank(&self, i: usize) -> Rank {
        let c = self.result.as_ref().map(|(_, c)| c);
        let differences = c.map_or(0, |c| c.files.totals.differences()) + self.packages.as_ref().map_or(0, |p| p.counts().modified);
        (differences == 0, Reverse(c.map_or(0, |c| c.unassigned.php_files())), i)
    }

    /// Its directory, its layout and whether it was compared.
    fn place(&self) -> Option<(&'f [u8], &'static Layout, bool)> {
        Some((self.root, LAYOUTS.get(self.layout)?, self.result.is_some()))
    }

    /// "stopped": why the comparison ended early, if it did.
    fn finish(self, stopped: Option<&str>) -> (Application, Option<Collected<'f>>) {
        let (hash, c) = self.result.map_or((None, None), |(h, c)| (Some(h), Some(c)));
        let totals = c.as_ref().map_or(Totals::default(), |c| c.files.totals);
        let (integrity, integrity_gap, reason) = match (&self.version, hash) {
            (Err(e), _) => (Integrity::Unverifiable, Some(Gap::NotCompared), Some(e.clone())),
            (Ok(v), None) => match stopped {
                Some(why) => (Integrity::Unverifiable, Some(Gap::NotCompared), Some(why.into())),
                None => {
                    let why = format!("there is no usable reference for {} {v}", self.cms.name());
                    (Integrity::Unverifiable, Some(Gap::NoReference), Some(why))
                }
            },
            (Ok(_), Some(_)) if totals.differences() > 0 => (Integrity::Modified, None, None),
            (Ok(_), Some(_)) if totals.files_unverifiable > 0 => (Integrity::Unverifiable, Some(Gap::Incomplete), None),
            (Ok(_), Some(_)) => (Integrity::Verified, None, None),
        };
        let mut a = Application {
            path: PathName::new(if self.root.is_empty() { b"/" } else { self.root }),
            application: self.cms,
            version: self.version.ok(),
            language: self.language,
            integrity,
            integrity_gap,
            reason,
            reference: None,
            probable_cause: None,
            hash,
            totals,
            verified_to_review_total: 0,
            verified_to_review: Vec::new(),
            modified: Vec::new(),
            missing: Vec::new(),
            unexpected: Vec::new(),
            unverifiable: Vec::new(),
            unassigned_php: None,
            php_not_compared: None,
            packages: self.packages.map(packages::Collected::report),
        };
        let Some(c) = c else { return (a, None) };
        let Differences { verified_to_review_total, verified_to_review, modified, missing, unexpected, unverifiable, .. } = c.files;
        (a.modified, a.missing, a.unexpected, a.unverifiable) = (modified, missing, unexpected, unverifiable);
        (a.verified_to_review, a.verified_to_review_total) = (verified_to_review, verified_to_review_total);
        a.reference = Some(c.reference);
        a.probable_cause = c.probable_cause;
        (a, Some(c.unassigned))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_applications_of_the_report_keep_their_lists() {
        let mut kept = Kept::default();
        let mut lists = BTreeSet::new();
        for i in 0..5000 {
            lists.insert(i);
            if let Some(out) = kept.add((i % 2 == 0, Reverse((i % 700) as u64), i)) {
                assert!(lists.remove(&out));
            }
            assert!(lists.len() <= LISTED_APPLICATIONS);
        }
        let mut all: Vec<Rank> = (0..5000).map(|i| (i % 2 == 0, Reverse((i % 700) as u64), i)).collect();
        all.sort_unstable();
        assert_eq!(lists, all.iter().take(LISTED_APPLICATIONS).map(|r| r.2).collect());
    }

    #[test]
    fn long_paths_do_not_fill_the_memory() {
        let mut d = Differences::new(LISTED_PATHS);
        for i in 0..1000 {
            let p = format!("{i:04}{}", "x".repeat(4000));
            d.add(p.as_bytes(), Integrity::Missing, None, None);
            d.add(p.as_bytes(), Integrity::Unexpected, None, None);
        }
        assert_eq!((d.totals.files_missing, d.totals.files_unexpected), (1000, 1000));
        assert!(d.bytes <= LISTED_BYTES + 4 * 4096 && !d.missing.is_empty() && !d.unexpected.is_empty());
        d.forget();
        assert!(d.missing.is_empty() && d.totals.files_missing == 1000);
    }
}
