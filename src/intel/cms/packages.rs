// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Plugins and themes of WordPress: name, version and comparison with a reference (report-only)
// Implements: ADR-014, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — package list, header reader and unit tests
// =============================================================================
//! The plugins and themes of an application, each with what a reference says about it.
//!
//! Name and version come from files that others can write. They are read as text from the first 8 KiB, as
//! WordPress does it, and only select a reference: a package is VERIFIED only if all its files are equal
//! to that reference, so a false version leads to no reference or to differences.
//!
//! Every package is counted. The report has at most [`LISTED_PACKAGES`] of an application, those with
//! differences first. An application below a package is no reason to leave files out here.

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use serde::Serialize;

use super::layout::{Layout, PackageKind, valid_version};
use super::reference::{Files, Hash};
use super::store::{Answer, Store};
use super::unassigned::PHP_MAX;
use super::{Cause, Differences, Gap, Hits, Integrity, Listed, Reader, Totals, compare_files, path, regular};
use crate::filesystem::reader::{HashWant, candidate_now};
use crate::intel::context::php_name;
use crate::intel::duplicates::PathName;
use crate::model::{Disposition, FileEntry, Reason};

/// Packages listed per application.
pub const LISTED_PACKAGES: usize = 100;
/// Paths of each list of one package.
pub const PACKAGE_PATHS: usize = 20;
/// Bytes of the paths in the lists of all packages of one application.
const PACKAGE_BYTES: usize = 128 << 10;
/// WordPress looks for the header in this part of a file.
const HEADER_BYTES: usize = 8 << 10;
/// Characters kept of a name from a header.
const TITLE_MAX: usize = 100;

/// Where a reference of a package comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The release of the application contains the package.
    ApplicationRelease,
    /// The list of WordPress.org in the store.
    PublisherList,
    /// An unpacked package in the store. Nobody checked where the administrator got it.
    OwnCopy,
}

/// Every source with its stable name.
pub const SOURCES: &[(Source, &str)] =
    &[(Source::ApplicationRelease, "application_release"), (Source::PublisherList, "publisher_list"), (Source::OwnCopy, "own_copy")];

#[derive(Debug, Clone, Serialize)]
pub struct PackageReference {
    #[serde(flatten)]
    pub path: PathName,
    pub source: Source,
}

/// One plugin or theme.
#[derive(Debug, Serialize)]
pub struct Package {
    #[serde(flatten)]
    pub path: PathName,
    pub kind: PackageKind,
    /// The name that its header states: text of the site, no proof of anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub integrity: Integrity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity_gap: Option<Gap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<PackageReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<Hash>,
    /// Whether the list of names of the publisher has its directory. False is no sign of malware and
    /// true no proof of origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_in_publisher_list: Option<bool>,
    /// Files and PHP files in it, by name.
    pub files: u64,
    pub php_files: u64,
    #[serde(flatten)]
    pub hits: Hits,
    #[serde(flatten)]
    pub totals: Totals,
    pub verified_to_review_total: u64,
    pub verified_to_review: Vec<Listed>,
    pub modified: Vec<Listed>,
    pub missing: Vec<Listed>,
    pub unexpected: Vec<Listed>,
    pub unverifiable: Vec<Listed>,
}

/// The block `packages` of an application.
#[derive(Debug, Default, Serialize)]
pub struct Packages {
    pub found: u64,
    pub verified: u64,
    pub modified: u64,
    pub unverifiable: u64,
    pub listed: Vec<Package>,
}

/// The release of the application, while it is in memory.
#[derive(Clone, Copy)]
pub(super) struct Core<'r> {
    pub given: &'r Path,
    /// The directory of the application in an unpacked release.
    pub root: Option<&'r Path>,
    pub files: &'r Files,
    pub hash: Hash,
}

/// What a header states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Header {
    pub title: String,
    /// The version, or why there is none.
    pub version: Result<String, &'static str>,
}

/// The files of a package that have a header, with that header, or why it could not be read.
type Main = Result<(Vec<Vec<u8>>, Header), String>;

const TWO_VERSIONS: &str = "its headers do not state one and the same version";
/// Files with a header that are looked at in one package.
const HEADERS_MAX: usize = 10;

impl PackageKind {
    fn field(self) -> &'static str {
        match self {
            PackageKind::Plugin => "Plugin Name",
            PackageKind::Theme => "Theme Name",
        }
    }
}

/// The header of a plugin or theme, read as WordPress reads it. None: there is no name in the first 8 KiB.
pub(super) fn header(kind: PackageKind, content: &[u8]) -> Option<Header> {
    let text = String::from_utf8_lossy(content.get(..HEADER_BYTES).unwrap_or(content));
    let values = |name: &str| -> Vec<String> {
        let value = |line: &str| {
            let line = line.trim_start_matches([' ', '\t']);
            let line = line.strip_prefix("<?php").unwrap_or(line);
            let line = line.trim_start_matches([' ', '\t', '/', '*', '#', '@']);
            let (key, value) = line.split_at_checked(name.len())?;
            let value = value.strip_prefix(':').filter(|_| key.eq_ignore_ascii_case(name))?;
            let end = [value.find("*/"), value.find("?>")].into_iter().flatten().min().unwrap_or(value.len());
            Some(value.get(..end)?.trim().to_string())
        };
        text.split(['\n', '\r']).filter_map(value).filter(|v| !v.is_empty()).collect()
    };
    let title = values(kind.field()).into_iter().next()?.chars().take(TITLE_MAX).collect();
    let mut versions = values("Version");
    versions.dedup();
    let version = match versions.as_slice() {
        [] => Err("its header states no version"),
        [v] if valid_version(v) => Ok(v.clone()),
        [_] => Err("its header states a version with characters that no version has"),
        _ => Err(TWO_VERSIONS),
    };
    Some(Header { title, version })
}

/// A package among the results of the scan.
struct Found<'a, 'f> {
    kind: PackageKind,
    /// Its path. A directory has all of "files" below it; a plugin of one file is that file.
    path: &'f [u8],
    directory: bool,
    files: &'a [&'f FileEntry],
}

/// The packages while they are collected.
#[derive(Default)]
pub(super) struct Collected {
    counts: Packages,
    /// By their order in the report: at most [`LISTED_PACKAGES`].
    listed: BTreeMap<(u8, u64), Package>,
    bytes: usize,
}

impl Collected {
    fn add(&mut self, mut p: Package, bytes: usize) {
        self.counts.found += 1;
        let first = match p.integrity {
            Integrity::Modified => 0,
            Integrity::Verified if !p.hits.any() => 3,
            _ if p.hits.any() => 1,
            _ => 2,
        };
        match p.integrity {
            Integrity::Modified => self.counts.modified += 1,
            Integrity::Verified => self.counts.verified += 1,
            _ => self.counts.unverifiable += 1,
        }
        if self.bytes + bytes > PACKAGE_BYTES {
            // The totals stay and say that the lists are not complete.
            for l in [&mut p.verified_to_review, &mut p.modified, &mut p.missing, &mut p.unexpected, &mut p.unverifiable] {
                *l = Vec::new();
            }
        } else {
            self.bytes += bytes;
        }
        self.listed.insert((first, self.counts.found), p);
        if self.listed.len() > LISTED_PACKAGES {
            self.listed.pop_last();
        }
    }

    pub(super) fn counts(&self) -> &Packages {
        &self.counts
    }

    /// Drop everything but the totals.
    pub(super) fn forget(&mut self) {
        self.listed = BTreeMap::new();
    }

    pub(super) fn report(self) -> Packages {
        Packages { listed: self.listed.into_values().collect(), ..self.counts }
    }
}

/// Where references for packages are looked for.
type References<'r> = (Option<Core<'r>>, Option<&'r Result<Store, String>>);

/// The packages of the application in "root". "here": its files in path order.
pub(super) fn collect(
    root: &[u8],
    layout: &Layout,
    here: &[&FileEntry],
    (core, store): References<'_>,
    reader: &mut Reader<'_>,
) -> Collected {
    let mut all = Collected::default();
    let store: Option<Result<&Store, String>> = store.map(|s| match s {
        Err(e) => Err(format!("the store cannot be used: {e}")),
        Ok(s) => s.refused_for(path(if root.is_empty() { b"/" } else { root })).map_or(Ok(s), Err),
    });
    for (dir, kind) in layout.extensions {
        let base = [root, b"/", dir.as_bytes(), b"/"].concat();
        let from = here.partition_point(|f| f.path_bytes < base);
        let mut rest = here.get(from..).unwrap_or_default();
        rest = rest.get(..rest.partition_point(|f| f.path_bytes.starts_with(&base))).unwrap_or_default();
        // The files below one directory follow each other.
        while let Some(first) = rest.first() {
            let name = |f: &FileEntry| f.path_bytes.get(base.len()..).unwrap_or_default().split(|c| *c == b'/').next().map(<[u8]>::len);
            let end = base.len() + name(first).unwrap_or(0);
            let package = first.path_bytes.get(..end).unwrap_or_default();
            let n = rest.iter().take_while(|f| f.path_bytes.get(..end) == Some(package) && name(f) == name(first)).count();
            let (files, next) = rest.split_at(n.max(1));
            rest = next;
            let found = Found { kind: *kind, path: package, directory: first.path_bytes.len() > end, files };
            if let Some((mut p, bytes)) = found.examine(&base, dir, (core, store.as_ref()), reader) {
                let name = std::str::from_utf8(found.name()).ok().filter(|_| found.directory);
                p.name_in_publisher_list = store.as_ref().and_then(|s| s.as_ref().ok()?.is_published(*kind, name?));
                all.add(p, bytes);
            }
        }
    }
    all
}

impl Found<'_, '_> {
    /// The header and the files that have one; None: this is no package.
    fn header(&self, reader: &mut Reader<'_>) -> Option<Main> {
        let base = if self.directory { self.path.len() + 1 } else { self.path.len() - self.name().len() };
        let mut found: Option<(Vec<Vec<u8>>, Header)> = None;
        let mut unread = None;
        for f in self.files {
            let name = f.path_bytes.get(base..).unwrap_or_default();
            let here = !name.contains(&b'/')
                && match self.kind {
                    PackageKind::Plugin => php_name(name),
                    PackageKind::Theme => name == b"style.css",
                };
            if !here {
                continue;
            }
            let skipped = f.reasons.first().filter(|_| !regular(f));
            let read = match skipped {
                Some(r) if f.disposition == Disposition::Skipped => Err(Cause::of(r)),
                _ => reader.read(candidate_now(path(&f.path_bytes)), PHP_MAX, HashWant::default()),
            };
            match read {
                Err(c) => unread = Some(c),
                Ok(_) => match (header(self.kind, reader.body()), &mut found) {
                    (Some(h), None) => found = Some((vec![name.to_vec()], h)),
                    // Several plugins in one directory: one version for all of them, or none.
                    (Some(h), Some((names, first))) => {
                        if h.version != first.version {
                            first.version = Err(TWO_VERSIONS);
                        }
                        if names.len() < HEADERS_MAX {
                            names.push(name.to_vec());
                        }
                    }
                    (None, _) => {}
                },
            }
        }
        match (found, unread) {
            (Some(f), _) => Some(Ok(f)),
            (None, Some(c)) => Some(Err(format!("its header could not be read: {}", c.text()))),
            (None, None) if !self.directory => None,
            (None, None) => Some(Err(match self.kind {
                PackageKind::Plugin => "no PHP file in it has the header of a plugin in its first 8 KiB",
                PackageKind::Theme => "it has no style.css with the header of a theme",
            }
            .into())),
        }
    }

    fn name(&self) -> &[u8] {
        self.path.rsplit(|c| *c == b'/').next().unwrap_or_default()
    }

    /// The package with the bytes of its lists; None: there is no program here.
    fn examine(
        &self,
        base: &[u8],
        dir: &str,
        (core, store): (Option<Core<'_>>, Option<&Result<&Store, String>>),
        reader: &mut Reader<'_>,
    ) -> Option<(Package, usize)> {
        let php = |f: &&&FileEntry| php_name(&f.path_bytes);
        let closed = |f: &FileEntry| {
            let no_file = !regular(f) && !f.reasons.iter().any(|r| matches!(r, Reason::NotRegularFile(_)));
            no_file && candidate_now(path(&f.path_bytes)).is_err()
        };
        let php_files = self.files.iter().filter(php).count() as u64;
        // A link or a closed directory in the place of a package.
        let link = self.files.first().filter(|f| !self.directory && closed(f));
        if let Some(f) = link {
            let why = f.reasons.first().map_or(Cause::NotReadCompletely, Cause::of);
            return Some((self.package(None, Err((Gap::NotCompared, format!("it was not entered: {}", why.text())))), 0));
        }
        let style = |f: &&FileEntry| self.kind == PackageKind::Theme && f.path_bytes.ends_with(b"/style.css");
        if php_files == 0 && !self.files.iter().any(|f| style(f) || closed(f)) {
            return None;
        }
        let (mains, h) = match self.header(reader)? {
            Ok(x) => x,
            Err(why) => return Some((self.package(None, Err((Gap::NotCompared, why))), 0)),
        };
        let version = match &h.version {
            Ok(v) => v.clone(),
            Err(why) => {
                let why = (*why).to_string();
                return Some((self.package(Some(h), Err((Gap::NotCompared, why))), 0));
            }
        };
        let inside = [dir.as_bytes(), b"/", self.path.get(base.len()..).unwrap_or_default()].concat();
        let answer = match store {
            None => Ok(Answer::Nothing),
            Some(Err(why)) => Err(why.clone()),
            Some(Ok(s)) => {
                // Its own name only: hello.php of WordPress differs from that of the plugin hello-dolly.
                let name = std::str::from_utf8(self.name()).unwrap_or_default();
                s.find(self.kind, name, &version, &mains, reader)
            }
        };
        let (found, gap) = match answer {
            Ok(Answer::Loaded(l)) => {
                let files = if self.directory { l.files } else { l.files.only(self.name()) };
                let reference = PackageReference { path: PathName::new(l.path.as_os_str().as_bytes()), source: l.source };
                (Some((reference, files, l.hash)), None)
            }
            Ok(Answer::Nothing) => (None, Some((Gap::NoReference, format!("there is no reference for version {version} of it")))),
            Ok(Answer::NotPublished(date)) => {
                (None, Some((Gap::NoReference, format!("the publisher had no reference for version {version} of it on {date}"))))
            }
            Err(why) => (None, Some((Gap::NotCompared, why))),
        };
        // The release of the application has the version that came with it.
        let found = found.or_else(|| core.and_then(|c| mains.iter().find_map(|m| self.bundled(c, &inside, m, &version, reader))));
        let Some((reference, files, hash)) = found else { return Some((self.package(Some(h), Err(gap?)), 0)) };
        if files.is_empty() {
            let why = "the reference does not have this file".to_string();
            return Some((self.package(Some(h), Err((Gap::NotCompared, why))), 0));
        }
        let mut d = Differences::new(PACKAGE_PATHS);
        let below = if self.directory { [self.path, b"/"].concat() } else { base.to_vec() };
        compare_files(&below, self.files, &files, hash, true, &mut d, reader);
        for wanted in [true, false] {
            for f in self.files.iter().filter(|f| php_name(&f.path_bytes) == wanted) {
                let name = f.path_bytes.get(below.len()..).unwrap_or_default();
                if files.contains(name) || files.has_directory(name) {
                    continue;
                }
                match regular(f) {
                    true => d.add(&f.path_bytes, Integrity::Unexpected, Some(f), None),
                    false => {
                        let why = f.reasons.first().map_or(Cause::NotReadCompletely, Cause::of);
                        d.add(&f.path_bytes, Integrity::Unverifiable, Some(f), Some(why));
                    }
                }
            }
        }
        let bytes = d.bytes;
        Some((self.package(Some(h), Ok((reference, hash, d))), bytes))
    }

    /// The files of the package in the release of the application, if that has the same version of it.
    fn bundled(
        &self,
        core: Core<'_>,
        inside: &[u8],
        main: &[u8],
        version: &str,
        reader: &mut Reader<'_>,
    ) -> Option<(PackageReference, Files, Hash)> {
        let files = if self.directory { core.files.others_below(inside) } else { core.files.other_alone(inside, main) };
        let expected = files.digest(main)?;
        let full = if self.directory { [self.path, b"/", main].concat() } else { self.path.to_vec() };
        let own = reader.read(candidate_now(path(&full)), 0, core.hash.want()).ok().and_then(|o| core.hash.of(&o.digests));
        // A checksum list does not state the version of a package: only an equal main file shows it.
        if own != Some(expected) {
            let main = if self.directory { [inside, b"/", main].concat() } else { inside.to_vec() };
            let file = core.root?.join(path(&main));
            reader.read(candidate_now(&file), PHP_MAX, HashWant::default()).ok()?;
            let there = header(self.kind, reader.body())?;
            if there.version.as_deref() != Ok(version) {
                return None;
            }
        }
        let path = PathName::new(core.given.as_os_str().as_bytes());
        Some((PackageReference { path, source: Source::ApplicationRelease }, files, core.hash))
    }

    fn package(&self, header: Option<Header>, result: Result<(PackageReference, Hash, Differences), (Gap, String)>) -> Package {
        let count = |keep: &dyn Fn(&FileEntry) -> bool| self.files.iter().filter(|f| keep(f)).count() as u64;
        let (title, version) = header.map_or((None, None), |h| (Some(h.title), h.version.ok()));
        let (reference, hash, d, gap, reason) = match result {
            Ok((r, h, d)) => (Some(r), Some(h), d, None, None),
            Err((g, why)) => (None, None, Differences::default(), Some(g), Some(why)),
        };
        let (integrity, integrity_gap) = match gap {
            Some(g) => (Integrity::Unverifiable, Some(g)),
            None if d.totals.differences() > 0 => (Integrity::Modified, None),
            None if d.totals.files_unverifiable > 0 => (Integrity::Unverifiable, Some(Gap::Incomplete)),
            None => (Integrity::Verified, None),
        };
        Package {
            path: PathName::new(self.path),
            kind: self.kind,
            title,
            version,
            integrity,
            integrity_gap,
            reason,
            reference,
            hash,
            name_in_publisher_list: None,
            files: count(&|f| regular(f)),
            php_files: count(&|f| php_name(&f.path_bytes)),
            hits: self.files.iter().fold(Hits::default(), |mut h, f| {
                h.add(f);
                h
            }),
            totals: d.totals,
            verified_to_review_total: d.verified_to_review_total,
            verified_to_review: d.verified_to_review,
            modified: d.modified,
            missing: d.missing,
            unexpected: d.unexpected,
            unverifiable: d.unverifiable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin(text: &str) -> Option<(String, Result<String, &'static str>)> {
        header(PackageKind::Plugin, text.as_bytes()).map(|h| (h.title, h.version))
    }

    #[test]
    fn a_header_is_read_as_wordpress_reads_it() {
        let ok = |t: &str, v: &str| Some((t.to_string(), Ok(v.to_string())));
        for text in [
            "<?php\n/*\nPlugin Name: A b\nVersion: 1.2\n*/",
            "<?php\r\n/**\r\n * Plugin Name:   A b  \r\n * Version:1.2\r\n */",
            "<?php /* Plugin Name: A b */\n// Version: 1.2 ?>",
            "<?php\n# plugin name: A b\n# VERSION: 1.2",
            "<?php\n * @Plugin Name: A b\n * Version: 1.2\n * Version: 1.2\n * @version 9",
        ] {
            assert_eq!(plugin(text), ok("A b", "1.2"), "{text}");
        }
        for none in ["", "<?php echo 1;", "Plugin Name:\nVersion: 1", "x Plugin Name: a", "Theme Name: a", "Plugin Name a"] {
            assert_eq!(plugin(none), None, "{none}");
        }
        assert!(header(PackageKind::Theme, b"/*\nTheme Name: T\nVersion: 2.0\n*/").is_some_and(|h| h.version.as_deref() == Ok("2.0")));
        // Not in the first 8 KiB, or cut there.
        assert_eq!(plugin(&format!("<?php\n{}\nPlugin Name: a\nVersion: 1", "x".repeat(HEADER_BYTES))), None);
        let late = format!("<?php\nPlugin Name: a\n{}\nVersion: 1", "x".repeat(HEADER_BYTES));
        assert_eq!(plugin(&late).map(|h| h.1.is_err()), Some(true));
    }

    #[test]
    fn a_version_that_is_not_certain_is_no_version() {
        for v in ["Version: 1.0\nVersion: 2.0", "Version: ../x", "Version: ..", "Version: -x", "Version: 1.0 beta", "Version: <b>1</b>", ""]
        {
            assert!(plugin(&format!("Plugin Name: a\n{v}")).is_some_and(|h| h.1.is_err()), "{v}");
        }
        assert_eq!(plugin(&format!("Plugin Name: {}\nVersion: 1", "é".repeat(5000))).map(|h| h.0.chars().count()), Some(TITLE_MAX));
    }
}
