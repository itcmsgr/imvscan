// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PHP files of an application that the comparison with its release does not cover (report-only)
// Implements: ADR-014, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — collection, limits and unit tests
// =============================================================================
//! PHP files that are not among the compared program files: in the web root, where WordPress loads PHP
//! by itself, and in every other directory, there in groups.
//!
//! Every such file is counted; no name and no path is left out. A file without any code is counted
//! apart ([`runs_code`]), and so is one that is equal to the file of the release in that place.
//! During the scan of the results only references to them are kept, at most [`LISTED_FILES`] and
//! [`LISTED_DIRECTORIES`] per application; the paths are written once, for the applications that the
//! report lists, and at most [`REPORT_PATHS`] of them.
//!
//! [`NotCompared`] counts the PHP files of an application that has no comparison at all: its files are
//! left out of the application around it, so they have to be named here.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::os::unix::ffi::OsStrExt;

use serde::Serialize;

use super::layout::{Layout, PackageKind, Place, Single};
use super::packages::{Header, header};
use super::reference::{Files, Hash};
use super::{Cause, Hits, Integrity, Listed, Reader, path, regular};
use crate::filesystem::reader::{HashWant, candidate_now};
use crate::intel::context::{observed_place, php_name, runs_code};
use crate::intel::duplicates::PathName;
use crate::model::{Disposition, FileEntry, Reason};

/// Single files listed per application.
pub const LISTED_FILES: usize = 100;
/// Directories listed per application.
pub const LISTED_DIRECTORIES: usize = 50;
/// PHP files named per directory.
const EXAMPLES: usize = 3;
/// PHP files named per directory with packages, each from another package, and per application without a comparison.
const MORE_EXAMPLES: usize = 10;
/// Paths of all these lists in one report.
pub const REPORT_PATHS: usize = 5000;
/// A larger PHP file is not examined: it counts as code.
pub(super) const PHP_MAX: usize = 1 << 20;

#[derive(Debug, Serialize)]
pub struct Directory {
    #[serde(flatten)]
    pub path: PathName,
    /// Files there that are not part of the comparison.
    pub files: u64,
    pub php_files: u64,
    /// Only for a directory with packages: how many directories below it have such PHP files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packages: Option<u64>,
    /// Among the PHP files.
    #[serde(flatten)]
    pub hits: Hits,
    /// The first PHP files in path order; of a directory with packages, the first of each package.
    pub examples: Vec<Listed>,
}

/// The block `php_not_compared` of an application without a comparison. The files are counted by name.
#[derive(Debug, Default, Serialize)]
pub struct NotCompared {
    pub php_files: u64,
    /// Among them.
    #[serde(flatten)]
    pub hits: Hits,
    /// The first ones in path order.
    pub examples: Vec<Listed>,
    /// Files that every complete installation has, and how many of them are there.
    pub typical_files: u64,
    pub typical_files_found: u64,
    /// Less than half of them: a part of an application, or a directory that only looks like one.
    pub few_typical_files: bool,
}

/// The block `unassigned_php` of an application that was compared. Every total is exact.
#[derive(Debug, Serialize)]
pub struct Unassigned {
    /// Everything in these places was entered and read.
    pub complete: bool,
    /// PHP files with code, or whose content could not be examined, in all lists together.
    pub php_files: u64,
    /// Among them.
    #[serde(flatten)]
    pub hits: Hits,
    pub web_root: Vec<Listed>,
    pub web_root_total: u64,
    pub wp_content: Vec<Listed>,
    pub wp_content_total: u64,
    pub must_use_plugins: Vec<Listed>,
    pub must_use_plugins_total: u64,
    pub directories: Vec<Directory>,
    pub directories_total: u64,
    /// PHP files of the release in the same places, with the same content.
    pub php_verified: u64,
    /// PHP files in the same places that do nothing.
    pub php_without_code: u64,
    /// Not listed here: `scan --observations` names those with code.
    pub php_in_observed_places: u64,
    /// Not listed: in the directories of plugins and themes.
    pub php_in_packages: u64,
    /// Applications below this one. Their files are not counted here.
    pub other_applications: u64,
    /// Links, directories and PHP files in the same places that were not entered or read.
    pub not_examined: u64,
}

struct Entry<'f> {
    file: &'f FileEntry,
    /// Of a must-use plugin or a drop-in.
    header: Option<Box<Header>>,
    integrity: Integrity,
    reason: Option<Cause>,
}

#[derive(Default)]
struct List<'f> {
    entries: Vec<Entry<'f>>,
    total: u64,
}

struct Group<'f> {
    path: &'f [u8],
    files: u64,
    php: u64,
    hits: Hits,
    /// For a directory with packages: how many have PHP files, and the last one of them.
    packages: Option<(u64, &'f [u8])>,
    examples: Vec<Entry<'f>>,
}

impl<'f> Group<'f> {
    fn new(path: &'f [u8], container: bool) -> Self {
        Group { path, files: 0, php: 0, hits: Hits::default(), packages: container.then_some((0, &[][..])), examples: Vec::new() }
    }

    fn paths(&self) -> usize {
        1 + self.examples.len()
    }

    fn add(&mut self, entry: Entry<'f>) {
        self.php += 1;
        self.hits.add(entry.file);
        let max = match &mut self.packages {
            None => EXAMPLES,
            Some((n, last)) => {
                let name = entry.file.path_bytes.get(self.path.len() + 1..).unwrap_or_default();
                let package = name.split(|c| *c == b'/').next().unwrap_or_default();
                if *n > 0 && *last == package {
                    return;
                }
                (*n, *last) = (*n + 1, package);
                MORE_EXAMPLES
            }
        };
        if self.examples.len() < max {
            self.examples.push(entry);
        }
    }
}

/// What is found in one application, with references to the results of the scan instead of paths.
pub(super) struct Collected<'f> {
    layout: &'static Layout,
    /// Length of the path of the application with the '/' after it.
    base: usize,
    /// The applications below this one.
    others: BTreeSet<&'f [u8]>,
    web_root: List<'f>,
    wp_content: List<'f>,
    must_use: List<'f>,
    /// Directories that the release does not have. Their files follow each other.
    directories: Vec<Group<'f>>,
    current: Option<Group<'f>>,
    /// Directories that the release has or that hold packages: no more than the release has directories.
    known: BTreeMap<&'f [u8], Group<'f>>,
    directories_total: u64,
    php_files: u64,
    hits: Hits,
    verified: u64,
    without_code: u64,
    observed: u64,
    packages: u64,
    not_examined: u64,
}

/// What the content of a PHP file says.
enum Content {
    Nothing,
    Code,
    Unknown(Cause),
}

fn examine(f: &FileEntry, reader: &mut Reader<'_>) -> Content {
    let skipped = f.reasons.first().filter(|r| f.disposition == Disposition::Skipped && **r != Reason::OwnRuleFile);
    if let Some(r) = skipped {
        return Content::Unknown(Cause::of(r));
    }
    if f.size > PHP_MAX as u64 {
        reader.body.clear();
        return Content::Code;
    }
    match reader.read(candidate_now(path(&f.path_bytes)), PHP_MAX, HashWant::default()) {
        Ok(_) if runs_code(reader.body()) => Content::Code,
        Ok(_) => Content::Nothing,
        Err(c) => Content::Unknown(c),
    }
}

/// What the comparison says about a PHP file outside it. Decided here only: the file from
/// which the application itself reads its settings has no reference at any publisher; every other file is
/// one that the release does not have.
fn statement(layout: &Layout, name: &[u8]) -> Integrity {
    if layout.is_settings(name) { Integrity::Unverifiable } else { Integrity::Unexpected }
}

/// [`NotCompared`] with references to the results of the scan instead of paths.
pub(super) struct Rest<'f> {
    layout: &'static Layout,
    base: usize,
    pub(super) report: NotCompared,
    examples: Vec<&'f FileEntry>,
}

impl Rest<'_> {
    pub(super) fn report(self) -> NotCompared {
        // Without a release nothing can be called unexpected.
        let listed = |f: &&FileEntry| Listed {
            remark: self.layout.remark(f.path_bytes.get(self.base..).unwrap_or_default()),
            ..Listed::new(&f.path_bytes, Integrity::Unverifiable, Some(f), None)
        };
        let examples = self.examples.iter().map(listed).collect();
        NotCompared { examples, ..self.report }
    }
}

/// The PHP files of the applications without a comparison, by the place of the application in "roots".
/// A file belongs to the innermost application above it. "all": every file of the scan in path order.
pub(super) fn not_compared<'f>(roots: &[(&[u8], &'static Layout, bool)], all: &[&'f FileEntry]) -> BTreeMap<usize, Rest<'f>> {
    let mut places: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    let mut found = BTreeMap::new();
    for (i, (root, layout, compared)) in roots.iter().enumerate() {
        places.entry(root).or_default().push(i);
        if !compared {
            let there = |t: &&&str| {
                let full = [root, &b"/"[..], t.as_bytes()].concat();
                all.binary_search_by(|f| f.path_bytes.as_slice().cmp(&full)).is_ok()
            };
            let (n, here) = (layout.typical.len(), layout.typical.iter().filter(there).count());
            let few_typical_files = here * 2 < n;
            let report =
                NotCompared { typical_files: n as u64, typical_files_found: here as u64, few_typical_files, ..NotCompared::default() };
            found.insert(i, Rest { layout, base: root.len() + 1, report, examples: Vec::new() });
        }
    }
    if found.is_empty() {
        return found;
    }
    for f in all.iter().filter(|f| php_name(&f.path_bytes)) {
        let above = path(&f.path_bytes).ancestors().skip(1).map(|p| p.as_os_str().as_bytes());
        // The root directory of the system is the empty path here.
        let inner = above.map(|p| if p == b"/" { &[][..] } else { p }).find_map(|p| places.get(p));
        for i in inner.into_iter().flatten() {
            let Some(n) = found.get_mut(i) else { continue };
            n.report.php_files += 1;
            n.report.hits.add(f);
            if n.examples.len() < MORE_EXAMPLES {
                n.examples.push(f);
            }
        }
    }
    found
}

impl<'f> Collected<'f> {
    /// "roots": the directories of all applications of the scan.
    pub(super) fn new(root: &[u8], layout: &'static Layout, roots: &BTreeSet<&'f [u8]>) -> Self {
        let base = [root, b"/"].concat();
        let from: (Bound<&[u8]>, Bound<&[u8]>) = (Bound::Excluded(&base), Bound::Unbounded);
        Collected {
            layout,
            base: base.len(),
            others: roots.range::<[u8], _>(from).copied().take_while(|r| r.starts_with(&base)).collect(),
            web_root: List::default(),
            wp_content: List::default(),
            must_use: List::default(),
            directories: Vec::new(),
            current: None,
            known: BTreeMap::new(),
            directories_total: 0,
            php_files: 0,
            hits: Hits::default(),
            verified: 0,
            without_code: 0,
            observed: 0,
            packages: 0,
            not_examined: 0,
        }
    }

    fn in_other_application(&self, f: &FileEntry) -> bool {
        let above = path(&f.path_bytes).ancestors().skip(1).map(|p| p.as_os_str().as_bytes());
        !self.others.is_empty() && above.take_while(|p| p.len() >= self.base).any(|p| self.others.contains(p))
    }

    /// Take an object that is neither a program file nor additional. The objects come in path order, so
    /// those below one directory follow each other. True: it is equal to the file of the release.
    pub(super) fn add(&mut self, f: &'f FileEntry, (reference, hash): (&Files, Hash), reader: &mut Reader<'_>) -> bool {
        if self.in_other_application(f) {
            return false;
        }
        let name = f.path_bytes.get(self.base..).unwrap_or_default();
        let place = self.layout.place(name, &|d| reference.release_has_directory(d));
        let regular = regular(f);
        let php = php_name(name);
        // Both: a directory above the application can have such a name too.
        let observed =
            php && regular && observed_place(&String::from_utf8_lossy(&f.path_bytes)) && observed_place(&String::from_utf8_lossy(name));
        if place == Place::Package || observed {
            self.observed += u64::from(observed);
            self.packages += u64::from(php && !observed);
            return false;
        }
        if !php {
            // A file is of no interest here, but PHP can lie behind a link or in a closed directory.
            let file = regular || f.reasons.iter().any(|r| matches!(r, Reason::NotRegularFile(_)));
            let file = file || (f.disposition == Disposition::Error && candidate_now(path(&f.path_bytes)).is_ok());
            self.not_examined += u64::from(!file);
            if file && let Some(g) = self.group(f, place, reference) {
                g.files += 1;
            }
            return false;
        }
        let mut integrity = statement(self.layout, name);
        let mut reason = None;
        if let Some(expected) = reference.other(name).filter(|_| regular) {
            match reader.read(candidate_now(path(&f.path_bytes)), 0, hash.want()).map(|o| hash.of(&o.digests)) {
                Ok(Some(d)) if d == expected => {
                    self.verified += 1;
                    return true;
                }
                Ok(Some(_)) => integrity = Integrity::Modified,
                Ok(None) => (integrity, reason) = (Integrity::Unverifiable, Some(Cause::NotReadCompletely)),
                Err(c) => (integrity, reason) = (Integrity::Unverifiable, Some(c)),
            }
        }
        let reason = match examine(f, reader) {
            Content::Nothing => {
                self.without_code += 1;
                if let Some(g) = self.group(f, place, reference) {
                    g.files += 1;
                }
                return false;
            }
            Content::Code => reason,
            Content::Unknown(c) => Some(c),
        };
        let header = header(PackageKind::Plugin, reader.body());
        // A plugin of one file is in the list of plugins.
        if place == Place::Directory(b"wp-content/plugins") && header.is_some() {
            self.packages += 1;
            return false;
        }
        self.not_examined += u64::from(reason.is_some());
        self.php_files += 1;
        self.hits.add(f);
        let entry = Entry { file: f, header: None, integrity, reason };
        let list = match place {
            Place::Single(Single::WebRoot) => &mut self.web_root,
            Place::Single(Single::WpContent) => &mut self.wp_content,
            Place::Single(Single::MustUse) => &mut self.must_use,
            Place::Directory(_) | Place::Container(_) | Place::Package => {
                if let Some(g) = self.group(f, place, reference) {
                    g.files += 1;
                    g.add(entry);
                }
                return false;
            }
        };
        list.total += 1;
        if list.entries.len() < LISTED_FILES {
            // WordPress loads files in these two places without a list of its own that names them.
            let named = place != Place::Single(Single::WebRoot);
            list.entries.push(Entry { header: header.filter(|_| named).map(Box::new), ..entry });
        }
        false
    }

    /// The group of a file at this place, if it belongs to one.
    fn group(&mut self, f: &'f FileEntry, place: Place<'_>, reference: &Files) -> Option<&mut Group<'f>> {
        let (d, container) = match place {
            Place::Directory(d) => (d, false),
            Place::Container(d) => (d, true),
            Place::Single(_) | Place::Package => return None,
        };
        let here = f.path_bytes.get(..self.base + d.len())?;
        if container || reference.release_has_directory(d) || self.layout.is_parent(d) {
            return Some(self.known.entry(here).or_insert_with(|| Group::new(here, container)));
        }
        if self.current.as_ref().is_none_or(|g| g.path != here) {
            self.leave();
            self.current = Some(Group::new(here, false));
        }
        self.current.as_mut()
    }

    fn leave(&mut self) {
        let Some(g) = self.current.take().filter(|g| g.php > 0) else { return };
        self.directories_total += 1;
        if self.directories.len() < LISTED_DIRECTORIES {
            self.directories.push(g);
        }
    }

    pub(super) fn finish(&mut self) {
        self.leave();
        let mut known: Vec<Group<'f>> = std::mem::take(&mut self.known).into_values().filter(|g| g.php > 0).collect();
        self.directories_total += known.len() as u64;
        // Neither kind hides the other.
        let half = LISTED_DIRECTORIES / 2;
        let unknown = self.directories.len().min(LISTED_DIRECTORIES.saturating_sub(known.len()).max(half));
        self.directories.truncate(unknown);
        known.truncate(LISTED_DIRECTORIES.saturating_sub(unknown));
        self.directories.append(&mut known);
        self.directories.sort_unstable_by_key(|g| g.path);
    }

    /// Drop everything but the totals.
    pub(super) fn forget(&mut self) {
        self.others = BTreeSet::new();
        self.directories = Vec::new();
        (self.web_root, self.wp_content, self.must_use) = (List::default(), List::default(), List::default());
    }

    pub(super) fn php_files(&self) -> u64 {
        self.php_files
    }

    pub(super) fn complete(&self) -> bool {
        self.not_examined == 0
    }

    /// The report, with at most "share" paths, and how many it has.
    pub(super) fn report(mut self, share: usize) -> (Unassigned, usize) {
        let below: usize = self.directories.iter().map(Group::paths).sum();
        let files = LISTED_FILES.min(share.saturating_sub(below).max(share / 2));
        // The longest list is cut first: many files in one place do not hide those in another.
        let mut lists = [&mut self.web_root.entries, &mut self.wp_content.entries, &mut self.must_use.entries];
        while lists.iter().map(|l| l.len()).sum::<usize>() > files {
            if let Some(l) = lists.iter_mut().max_by_key(|l| l.len()) {
                l.pop();
            }
        }
        let mut used = lists.iter().map(|l| l.len()).sum::<usize>();
        let (layout, base) = (self.layout, self.base);
        let listed = |e: &Entry<'_>| Listed {
            remark: layout.remark(e.file.path_bytes.get(base..).unwrap_or_default()),
            title: e.header.as_ref().map(|h| h.title.clone()),
            version: e.header.as_ref().and_then(|h| h.version.clone().ok()),
            ..Listed::new(&e.file.path_bytes, e.integrity, Some(e.file), e.reason)
        };
        let mut directories = Vec::new();
        for g in &self.directories {
            if used + g.paths() > share {
                break;
            }
            used += g.paths();
            directories.push(Directory {
                path: PathName::new(g.path),
                files: g.files,
                php_files: g.php,
                packages: g.packages.map(|(n, _)| n),
                hits: g.hits,
                examples: g.examples.iter().map(listed).collect(),
            });
        }
        let named = |l: List<'_>| l.entries.iter().map(listed).collect();
        let report = Unassigned {
            complete: self.complete(),
            php_files: self.php_files,
            hits: self.hits,
            web_root_total: self.web_root.total,
            wp_content_total: self.wp_content.total,
            must_use_plugins_total: self.must_use.total,
            directories,
            directories_total: self.directories_total,
            php_verified: self.verified,
            php_without_code: self.without_code,
            php_in_observed_places: self.observed,
            php_in_packages: self.packages,
            other_applications: self.others.len() as u64,
            not_examined: self.not_examined,
            web_root: named(self.web_root),
            wp_content: named(self.wp_content),
            must_use_plugins: named(self.must_use),
        };
        (report, used)
    }
}
