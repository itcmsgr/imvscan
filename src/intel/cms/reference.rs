// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Reference releases: unpacked directory or checksum list, bounded and refused as a whole if damaged
// Implements: ADR-014, SEC-009
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — reference loading, list parser and unit tests
// =============================================================================
//! The reference that the administrator gives: a directory with the unpacked official release, or a
//! checksum list. Nothing is downloaded. A reference that cannot be used completely is not used at
//! all: half a list would call good files additional.
//!
//! # Checksum list
//!
//! A text file as "md5sum" or "sha256sum" writes it, with two more lines that name the release:
//!
//! ```text
//! # application: wordpress
//! # version: 6.5.2
//! 0123456789abcdef0123456789abcdef  wp-admin/about.php
//! ```
//!
//! The paths come from outside. They are only compared with paths of the scan, never opened; a
//! list with a path that leaves the application is refused. The list that PrestaShop publishes in XML is
//! read as it is ([`prestashop`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::ops::Bound;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use md5::{Digest as _, Md5};
use serde::Serialize;

use super::layout::{Cms, LAYOUTS, Layout, valid_version};
use super::{Cause, Reader, VERSION_FILE_MAX, prestashop};
use crate::engine::{Event, ScanOptions, scan_with};
use crate::filesystem::reader::{Digests, HashWant, candidate_now, sha256};
use crate::model::Disposition;
use crate::signatures::load_sources;

/// Largest checksum list that is read.
pub const LIST_BYTES_MAX: u64 = 32 << 20;
/// Files of one reference.
pub const ENTRIES_MAX: usize = 200_000;
const PATH_MAX: usize = 4096;
const UNREADABLE: &str = "a file or directory in it could not be read completely";
/// Directories below a given directory in which the application is looked for.
const CHILDREN_MAX: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Directory,
    ChecksumList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Hash {
    Md5,
    Sha256,
}

impl Hash {
    pub fn want(self) -> HashWant {
        HashWant { md5: self == Hash::Md5, sha1: false, sha256: self == Hash::Sha256 }
    }

    /// The digest of this kind. An MD5 value fills the first half.
    pub fn of(self, d: &Digests) -> Option<Digest> {
        match self {
            Hash::Md5 => d.md5.and_then(|m| padded(&m)),
            Hash::Sha256 => d.sha256,
        }
    }

    /// The digest of "data" of this kind.
    pub(super) fn digest(self, data: &[u8]) -> Option<Digest> {
        match self {
            Hash::Md5 => padded(&Md5::digest(data)),
            Hash::Sha256 => Some(sha256(data)),
        }
    }
}

pub type Digest = [u8; 32];

fn padded(bytes: &[u8]) -> Option<Digest> {
    let mut d = [0; 32];
    d.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(d)
}

/// Which release a reference describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub kind: Kind,
    pub hash: Hash,
    pub layout: usize,
    pub version: String,
    /// The language of a WordPress release, if it names one: the release in English (US) does not.
    pub language: Option<String>,
    /// The directory of the application in a reference directory.
    pub root: Option<PathBuf>,
}

impl Identity {
    pub fn layout(&self) -> Option<&'static Layout> {
        LAYOUTS.get(self.layout)
    }
}

type Digests32 = BTreeMap<Box<[u8]>, Option<Digest>>;

/// The files of the release with their digests; None: the release has something else than a regular file there.
#[derive(Debug, Default)]
pub struct Files {
    compared: Digests32,
    /// Files of the release in places of the user: it is no difference if one is missing.
    others: Digests32,
    /// More digests that are permitted for a file: a publisher can change a file of a released version.
    more: BTreeMap<Box<[u8]>, Vec<Digest>>,
}

fn below(files: &Digests32, dir: &[u8]) -> bool {
    let below = [dir, b"/"].concat();
    let from: (Bound<&[u8]>, Bound<&[u8]>) = (Bound::Included(&below), Bound::Unbounded);
    files.range::<[u8], _>(from).next().is_some_and(|(p, _)| p.starts_with(&below))
}

impl Files {
    pub fn len(&self) -> usize {
        self.compared.len()
    }

    pub fn is_empty(&self) -> bool {
        self.compared.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], Option<Digest>)> {
        self.compared.iter().map(|(p, d)| (&**p, *d))
    }

    pub fn contains(&self, path: &[u8]) -> bool {
        self.compared.contains_key(path)
    }

    pub fn digest(&self, path: &[u8]) -> Option<Digest> {
        self.compared.get(path).copied().flatten()
    }

    /// Whether a file with this digest is equal to the file of the release.
    pub fn accepts(&self, path: &[u8], digest: &Digest) -> bool {
        self.digest(path) == Some(*digest) || self.more.get(path).is_some_and(|m| m.contains(digest))
    }

    /// Add a file; false: it was there already.
    pub(super) fn insert(&mut self, path: &[u8], digest: Digest) -> bool {
        self.compared.insert(path.into(), Some(digest)).is_none()
    }

    /// Give the directory "from" another name.
    pub(super) fn rename_directory(&mut self, from: &[u8], to: &[u8]) {
        let below = [from, b"/"].concat();
        for files in [&mut self.compared, &mut self.others] {
            let bounds: (Bound<&[u8]>, Bound<&[u8]>) = (Bound::Included(&below), Bound::Unbounded);
            let old: Vec<Box<[u8]>> =
                files.range::<[u8], _>(bounds).map(|(p, _)| p).take_while(|p| p.starts_with(&below)).cloned().collect();
            for p in old {
                if let (Some(d), Some(rest)) = (files.remove(&p), p.strip_prefix(from)) {
                    files.insert([to, rest].concat().into(), d);
                }
            }
        }
    }

    /// Add a file with every digest that is permitted for it.
    pub(super) fn permit(&mut self, path: &[u8], digests: Vec<Digest>) {
        let mut digests = digests.into_iter();
        self.compared.insert(path.into(), digests.next());
        let more: Vec<Digest> = digests.collect();
        if !more.is_empty() {
            self.more.insert(path.into(), more);
        }
    }

    /// Only the file "name", for a package of one file.
    pub(super) fn only(mut self, name: &[u8]) -> Files {
        self.compared.retain(|p, _| &**p == name);
        self
    }

    /// The digest of a file of the release that lies in a place of the user.
    pub fn other(&self, path: &[u8]) -> Option<Digest> {
        self.others.get(path).copied().flatten()
    }

    /// The files of the release below the directory "dir" in a place of the user, with their paths from there.
    pub fn others_below(&self, dir: &[u8]) -> Files {
        let below = [dir, b"/"].concat();
        let from: (Bound<&[u8]>, Bound<&[u8]>) = (Bound::Included(&below), Bound::Unbounded);
        let here = self.others.range::<[u8], _>(from).map_while(|(p, d)| Some((p.strip_prefix(below.as_slice())?.into(), *d)));
        Files { compared: here.collect(), ..Files::default() }
    }

    /// One such file, with the name "name".
    pub fn other_alone(&self, path: &[u8], name: &[u8]) -> Files {
        let file = self.others.get(path).map(|d| (name.into(), *d));
        Files { compared: file.into_iter().collect(), ..Files::default() }
    }

    /// Whether the program has a file below the directory "dir".
    pub fn has_directory(&self, dir: &[u8]) -> bool {
        below(&self.compared, dir)
    }

    /// The same for the whole release, with the places of the user.
    pub fn release_has_directory(&self, dir: &[u8]) -> bool {
        below(&self.compared, dir) || below(&self.others, dir)
    }

    /// Move the files in places of the user out of the comparison.
    fn separate(&mut self, layout: &Layout) {
        let (compared, others) = std::mem::take(&mut self.compared).into_iter().partition(|(p, _)| layout.compared(p));
        (self.compared, self.others) = (compared, others);
    }
}

/// What release the reference at "path" is for.
pub(super) fn identify(path: &Path, reader: &mut Reader<'_>) -> Result<Identity, String> {
    if path.is_dir() { find(path, reader) } else { read_list(path).map(|(id, _)| id) }
}

/// The files of the reference. "id": what [`identify`] said; the reference must still say the same.
pub(super) fn load(path: &Path, id: &Identity, reader: &mut Reader<'_>) -> Result<Files, String> {
    let (now, files) = match &id.root {
        None => read_list(path)?,
        Some(root) => {
            let mut files = hash_directory(root, reader)?;
            files.separate(id.layout().ok_or("unknown application")?);
            (find(root, reader)?, files)
        }
    };
    if now != *id {
        return Err("it changed during the scan".into());
    }
    if !id.layout().is_some_and(|l| files.contains(l.version_file.as_bytes())) {
        return Err("it does not have the file that states the version, so it is not complete".into());
    }
    Ok(files)
}

/// The one application in "path", in a directory below it or in "web" of such a directory: the
/// official archive of Drupal has its files there.
fn find(path: &Path, reader: &mut Reader<'_>) -> Result<Identity, String> {
    let path = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
    if let Some(id) = application_at(&path, reader)? {
        return Ok(id);
    }
    let mut below: Vec<PathBuf> = Vec::new();
    for e in std::fs::read_dir(&path).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            below.push(e.path());
        }
        if below.len() > CHILDREN_MAX {
            return Err("it has too many directories; give the directory of the application".into());
        }
    }
    below.sort();
    let mut found = None;
    for d in below {
        let here = match application_at(&d, reader)? {
            None => application_at(&d.join("web"), reader)?,
            id => id,
        };
        if let Some(id) = here {
            if found.is_some() {
                return Err("it holds more than one application; give the directory of one".into());
            }
            found = Some(id);
        }
    }
    found.ok_or_else(|| "no WordPress, Joomla, Drupal or PrestaShop was found in this directory".into())
}

fn application_at(root: &Path, reader: &mut Reader<'_>) -> Result<Option<Identity>, String> {
    for (layout, l) in LAYOUTS.iter().enumerate() {
        let Ok(c) = candidate_now(&root.join(l.version_file)) else { continue };
        if !l.also.iter().all(|f| candidate_now(&root.join(f)).is_ok()) {
            continue;
        }
        let read = reader.read(Ok(c), VERSION_FILE_MAX, HashWant::default()).is_ok();
        let version = if read { l.version_of(reader.body()) } else { None };
        let language = if read { l.language_of(reader.body()) } else { None };
        let version = version.ok_or_else(|| format!("the version of {} could not be read from {}", l.cms.name(), l.version_file))?;
        return Ok(Some(Identity { kind: Kind::Directory, hash: Hash::Sha256, layout, version, language, root: Some(root.to_path_buf()) }));
    }
    Ok(None)
}

/// Why the reference at "path" cannot be used, if that is so. Every file is opened and read once.
pub(super) fn verify(path: &Path, reader: &mut Reader<'_>) -> Result<(), String> {
    let id = identify(path, reader)?;
    match &id.root {
        None => Ok(()),
        Some(root) => list_directory(root, reader).map(|_| ()),
    }
}

/// Every file below "root", with its path from there; false: not a regular file.
/// The files are found by a scan without rules: the same walk, workers, limits and stop as for the
/// scanned paths.
fn list_directory(root: &Path, reader: &mut Reader<'_>) -> Result<BTreeMap<Box<[u8]>, bool>, String> {
    let no_rules = load_sources(&[], Vec::new(), &BTreeSet::new()).map_err(|e| e.to_string())?;
    let (mut files, mut bytes, mut unreadable) = (BTreeMap::new(), 0, false);
    scan_with(&[root.to_path_buf()], &no_rules, &ScanOptions::governed(reader.job), false, &mut |e| {
        let Event::File(f, _) = e else { return };
        bytes += f.bytes_read;
        unreadable |= f.disposition == Disposition::Error;
        let path = Path::new(OsStr::from_bytes(&f.path_bytes));
        let relative = path.strip_prefix(root).unwrap_or(path).as_os_str().as_bytes();
        if files.len() <= ENTRIES_MAX {
            files.insert(relative.into(), f.disposition == Disposition::Scanned);
        }
    });
    reader.bytes += bytes;
    if reader.job.stop_reason().is_some() {
        return Err(Cause::Stopped.text());
    }
    if unreadable {
        return Err(UNREADABLE.into());
    }
    if files.len() > ENTRIES_MAX {
        return Err(format!("it has more than {ENTRIES_MAX} files"));
    }
    Ok(files)
}

/// SHA-256 of every file below "root".
pub(super) fn hash_directory(root: &Path, reader: &mut Reader<'_>) -> Result<Files, String> {
    let mut files = Files::default();
    for (relative, regular) in list_directory(root, reader)? {
        if reader.job.stop_reason().is_some() {
            break;
        }
        let digest = match regular {
            false => None,
            true => {
                let read = reader.read(candidate_now(&root.join(OsStr::from_bytes(&relative))), 0, Hash::Sha256.want());
                Some(read.ok().and_then(|o| o.digests.sha256).ok_or(UNREADABLE)?)
            }
        };
        files.compared.insert(relative, digest);
    }
    // A list that ended early is no reference.
    if reader.job.stop_reason().is_some() { Err(Cause::Stopped.text()) } else { Ok(files) }
}

fn read_list(path: &Path) -> Result<(Identity, Files), String> {
    parse_list(&crate::platform::read_regular(path, false, LIST_BYTES_MAX).map_err(|e| e.to_string())?)
}

/// Parse a checksum list. An error names the line, never its content.
pub fn parse_list(content: &[u8]) -> Result<(Identity, Files), String> {
    let text = std::str::from_utf8(content).map_err(|_| "it is not a text file in UTF-8")?;
    if prestashop::is_list(text) {
        let (version, files) = prestashop::parse_list(text)?;
        return complete(Cms::Prestashop, version, Hash::Md5, files);
    }
    if !text.ends_with('\n') {
        return Err("its last line has no end, so the file may be cut off".into());
    }
    let (mut application, mut version, mut hash) = (None, None, None);
    let mut files = Files::default();
    for (n, line) in text.lines().enumerate() {
        let bad = |what: &str| format!("line {}: {what}", n + 1);
        if line.trim().is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            let Some((key, value)) = comment.split_once(':') else { continue };
            let value = value.trim();
            let twice = match key.trim() {
                "application" => application
                    .replace(Cms::from_id(value).ok_or_else(|| bad("the application must be wordpress, joomla, drupal or prestashop"))?)
                    .is_some(),
                "version" if valid_version(value) => version.replace(value.to_string()).is_some(),
                "version" => return Err(bad("this is not a version")),
                _ => false,
            };
            if twice {
                return Err(bad("the application or the version is given twice"));
            }
            continue;
        }
        let (hex, rest) = line.split_once(' ').ok_or_else(|| bad("not a checksum and a path"))?;
        // md5sum writes a second space, or '*' for its binary mode.
        let name = rest.strip_prefix([' ', '*']).ok_or_else(|| bad("not a checksum and a path"))?;
        let (kind, digest) = digest(hex).ok_or_else(|| bad("the checksum is neither MD5 nor SHA-256"))?;
        if *hash.get_or_insert(kind) != kind {
            return Err(bad("MD5 and SHA-256 are mixed"));
        }
        let name = safe(name).ok_or_else(|| bad("this path is not allowed in a list"))?;
        if files.compared.insert(name.as_bytes().into(), Some(digest)).is_some() {
            return Err(bad("this path is given twice"));
        }
        if files.len() > ENTRIES_MAX {
            return Err(format!("it has more than {ENTRIES_MAX} files"));
        }
    }
    let cms = application.ok_or("the line \"# application: ...\" is missing")?;
    let version = version.ok_or("the line \"# version: ...\" is missing")?;
    complete(cms, version, hash.ok_or("it has no checksums")?, files)
}

/// What a list describes, if it has the file that states the version.
fn complete(cms: Cms, version: String, hash: Hash, mut files: Files) -> Result<(Identity, Files), String> {
    let layout = LAYOUTS.iter().position(|l| l.cms == cms && files.contains(l.version_file.as_bytes()));
    let layout = layout.ok_or("it does not have the file that states the version, so it is not complete")?;
    let language = if cms == Cms::Wordpress { language_in(&files) } else { None };
    if let Some(l) = LAYOUTS.get(layout) {
        files.separate(l);
    }
    Ok((Identity { kind: Kind::ChecksumList, hash, layout, version, language, root: None }, files))
}

/// The language of a list of WordPress: that of its one main translation, "wp-content/languages/el.mo".
/// The files of other parts have a name with '-' ("admin-el.mo").
fn language_in(files: &Files) -> Option<String> {
    let mut all = files.compared.keys().filter_map(|p| {
        let name = p.strip_prefix(b"wp-content/languages/")?.strip_suffix(b".mo")?;
        std::str::from_utf8(name).ok().filter(|n| !n.contains('-') && valid_version(n))
    });
    let first = all.next()?;
    all.next().is_none().then(|| first.to_string())
}

pub(super) fn digest(hex: &str) -> Option<(Hash, Digest)> {
    let kind = match hex.len() {
        32 => Hash::Md5,
        64 => Hash::Sha256,
        _ => return None,
    };
    let digit = |b: &u8| char::from(*b).to_digit(16).and_then(|d| u8::try_from(d).ok());
    let bytes: Option<Vec<u8>> = hex.as_bytes().chunks(2).map(|p| Some(digit(p.first()?)? << 4 | digit(p.get(1)?)?)).collect();
    Some((kind, padded(&bytes?)?))
}

/// The path without a leading "./", if it stays inside the application and has no control characters.
pub(super) fn safe(path: &str) -> Option<&str> {
    let p = path.strip_prefix("./").unwrap_or(path);
    let ok = p.len() <= PATH_MAX && !p.chars().any(char::is_control) && p.split('/').all(|part| !matches!(part, "" | "." | ".."));
    ok.then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD5: &str = "0123456789abcdef0123456789ABCDEF";
    const HEAD: &str = "# application: wordpress\n# version: 6.5.2\n";

    fn list(lines: &str) -> Result<(Identity, Files), String> {
        parse_list(format!("{HEAD}{MD5}  wp-includes/version.php\n{lines}").as_bytes())
    }

    #[test]
    fn a_list_of_md5sum_is_read() {
        let (id, files) =
            list(&format!("# made by hand\n\n{MD5} *./index.php\r\n{MD5}  wp-admin/a b.php\n{MD5}  wp-content/x.php\n")).unwrap();
        assert_eq!((id.kind, id.hash, id.version.as_str()), (Kind::ChecksumList, Hash::Md5, "6.5.2"));
        let names: Vec<_> = files.iter().map(|(p, _)| String::from_utf8_lossy(p).into_owned()).collect();
        assert_eq!(names, ["index.php", "wp-admin/a b.php", "wp-includes/version.php"], "wp-content is the user's");
        assert!(files.other(b"wp-content/x.php").is_some() && files.other(b"index.php").is_none());
        assert!(files.release_has_directory(b"wp-content") && !files.has_directory(b"wp-content"));
        assert!(files.has_directory(b"wp-admin") && !files.has_directory(b"wp-adm") && !files.has_directory(b"index.php"));
    }

    #[test]
    fn a_list_names_its_language_by_its_main_translation() {
        let language = |names: &[&str]| {
            let lines: String = names.iter().map(|n| format!("{MD5}  wp-content/languages/{n}\n")).collect();
            list(&lines).unwrap().0.language
        };
        assert_eq!(language(&["admin-el.mo", "el.mo", "el.po", "plugins/akismet-el.mo"]).as_deref(), Some("el"));
        for none in [&[][..], &["admin-el.mo"], &["el.mo", "de_DE.mo"], &["plugins/el.mo"], &["..mo"], &["<b>.mo"]] {
            assert_eq!(language(none), None, "{none:?}");
        }
    }

    #[test]
    fn hostile_and_damaged_lists_are_refused_as_a_whole() {
        for path in
            ["../x", "/etc/passwd", "a/../../x", "a//b", "a/./b", "a/", "", ".", "..", "./", "a\tb", "a\u{1b}[2J", "a\u{0}b", ".//x"]
        {
            assert!(list(&format!("{MD5}  {path}\n")).is_err(), "{path:?}");
        }
        assert!(list(&format!("{MD5}  {}\n", "a".repeat(PATH_MAX + 1))).is_err());
        let sha = "0".repeat(64);
        for line in [
            "x".to_string(),
            MD5.to_string(),
            format!("{MD5} x"),
            format!("{}  x", &MD5[1..]),
            format!("{}g  x", &MD5[1..]),
            format!("{sha}  x"),
            format!("{MD5}  wp-includes/version.php"),
            "# version: 6.5.3".into(),
            "# application: wordpress".into(),
        ] {
            assert!(list(&format!("{line}\n")).is_err(), "{line}");
        }
        let v = format!("{MD5}  wp-includes/version.php\n");
        for text in [
            String::new(),
            HEAD.into(),
            v.clone(),
            format!("# application: wordpress\n{v}"),
            format!("# version: 6.5.2\n{v}"),
            format!("# application: typo3\n# version: 1\n{v}"),
            format!("# application: joomla\n# version: 1\n{v}"),
            format!("# application: wordpress\n# version: ../1\n{v}"),
            format!("# application: wordpress\n# version: ..\n{v}"),
            format!("# application: wordpress\n# version: .\n{v}"),
            format!("# application: wordpress\n# version: .x\n{v}"),
            format!("# application: wordpress\n# version: -x\n{v}"),
            format!("{HEAD}{v}{MD5}  index.ph"),
        ] {
            assert!(parse_list(text.as_bytes()).is_err(), "{text}");
        }
        assert!(parse_list(b"\xff\n").is_err());
    }

    #[test]
    fn a_very_large_list_is_refused() {
        let lines: String = (0..ENTRIES_MAX).map(|i| format!("{MD5}  wp-admin/{i}\n")).collect();
        assert!(list(&lines).unwrap_err().contains("more than"));
    }
}
