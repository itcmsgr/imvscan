// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Reference store: checksum lists and unpacked packages of WordPress plugins and themes, found by name and version
// Implements: ADR-014, SEC-009, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — store, trust check, list parser and unit tests
// =============================================================================
//! The reference store: one directory that the administrator fills, with references for plugins and themes.
//!
//! ```text
//! plugins/NAME/VERSION.json   the checksum list as WordPress.org publishes it
//! plugins/NAME/VERSION/       the unpacked package, for example of a commercial plugin
//! plugins/NAME/VERSION.none   one line with a date: the publisher had no list on that day
//! themes/NAME/VERSION/        the unpacked package
//! names/plugins.txt           all names of the publisher, see [`super::names`]; also themes.txt
//! ```
//!
//! Whoever can write here decides what is called VERIFIED. [`verify`] therefore refuses a store before the
//! scan if it, a directory above it or anything in it can be written by group or others, belongs to
//! another user than root and the owner of the store, or if that owner also owns the scanned site.
//!
//! Name and version come from the site. They become part of a path only if they are plain words
//! ([`valid_name`], [`valid_version`]). Nothing in the store is reached through a link. One reference is in
//! memory at a time. The paths in a list are compared with paths of the scan, never opened.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};

use super::layout::{PackageKind, valid_version};
use super::names::Names;
use super::packages::{Source, header};
use super::reference::{Digest, ENTRIES_MAX, Files, Hash, digest, hash_directory, safe};
use super::trust::{self, distrust, meta};
use super::unassigned::PHP_MAX;
use super::{Cause, Reader};
use crate::filesystem::reader::{HashWant, candidate_now};

/// Largest checksum list of a package.
pub const PACKAGE_LIST_MAX: usize = 8 << 20;
/// Checksums that a list permits for one file.
const VALUES_MAX: usize = 100;

/// Whether "n" can be the directory name of a plugin or theme and a part of a path: letters, digits, '.',
/// '-', '+' and '_', and no '.' or '-' at the start.
pub fn valid_name(n: &str) -> bool {
    (1..=200).contains(&n.len()) && !n.starts_with(['.', '-']) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
}

/// The store, checked.
pub(super) struct Store {
    /// Without any link in it.
    root: PathBuf,
    owner: u32,
    /// See [`super::Options::same_owner`].
    same_owner: bool,
    /// All names of the publisher, for each kind that the store has them for.
    pub(super) names: Vec<Names>,
}

/// A reference of the store.
pub(super) struct Loaded {
    pub path: PathBuf,
    pub source: Source,
    pub files: Files,
    pub hash: Hash,
}

/// What the store has for a package.
pub(super) enum Answer {
    Nothing,
    /// The publisher had no list on this day.
    NotPublished(String),
    Loaded(Box<Loaded>),
}

impl Store {
    pub(super) fn open(path: &Path, same_owner: bool) -> Result<Store, String> {
        let root = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
        let m = meta(&root)?;
        if m.directory != Some(true) {
            return Err("it is not a directory".into());
        }
        Ok(Store { root, owner: m.uid, same_owner, names: Vec::new() })
    }

    /// Read the lists of names.
    pub(super) fn with_names(mut self, now: SystemTime) -> Result<Store, String> {
        let dir = self.root.join("names");
        let today = crate::platform::rfc3339_utc(now);
        let today = today.get(..10).and_then(days).ok_or("the clock of this machine gives no date")?;
        for kind in [PackageKind::Plugin, PackageKind::Theme] {
            self.names.extend(Names::load(&dir, kind, today)?);
        }
        Ok(self)
    }

    /// Whether the publisher has a package of this name; None: there is no list.
    pub(super) fn is_published(&self, kind: PackageKind, name: &str) -> Option<bool> {
        self.names.iter().find(|n| n.report.kind == kind).map(|n| n.contains(name))
    }

    /// Why this store cannot be used for the site with this directory, if that is so.
    pub(super) fn refused_for(&self, site: &Path) -> Option<String> {
        if self.same_owner { None } else { trust::same_owner_as("store", self.owner, site) }
    }

    /// Whether "file" is there, and if it is a directory. It and all directories above it in the store are checked again.
    fn there(&self, file: &Path) -> Result<Option<bool>, String> {
        match std::fs::symlink_metadata(file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("the store could not be read: {e}")),
            Ok(_) => {}
        }
        for p in file.ancestors().take_while(|p| p.starts_with(&self.root)) {
            if let Some(why) = distrust(&meta(p)?, self.owner, false) {
                return Err(format!("the reference in the store cannot be trusted: {why}"));
            }
        }
        Ok(meta(file)?.directory)
    }

    /// The reference for this version of a package. "mains": the files of the site with its header.
    pub(super) fn find(
        &self,
        kind: PackageKind,
        name: &str,
        version: &str,
        mains: &[Vec<u8>],
        reader: &mut Reader<'_>,
    ) -> Result<Answer, String> {
        if !valid_name(name) || !valid_version(version) {
            return Ok(Answer::Nothing);
        }
        let of_kind = self.root.join(match kind {
            PackageKind::Plugin => "plugins",
            PackageKind::Theme => "themes",
        });
        let above = of_kind.join(name);
        let list = above.join(format!("{version}.json"));
        if self.there(&list)?.is_some() {
            if kind != PackageKind::Plugin {
                return Err("WordPress.org publishes no list for themes; give the unpacked package".into());
            }
            reader.read(candidate_now(&list), PACKAGE_LIST_MAX, HashWant::default()).map_err(|c| match c {
                Cause::NotReadCompletely => format!("its list is larger than {PACKAGE_LIST_MAX} bytes or could not be read"),
                c => format!("its list could not be read: {}", c.text()),
            })?;
            let (files, hash) = parse_package_list(reader.body(), name, version)?;
            return Ok(Answer::Loaded(Box::new(Loaded { path: list, source: Source::PublisherList, files, hash })));
        }
        let copy = above.join(version);
        if self.there(&copy)? == Some(true) {
            // An archive has one directory with the name of the package.
            let below = copy.join(name);
            let path = if self.there(&below)? == Some(true) { below } else { copy };
            let files = hash_directory(&path, reader)?;
            if files.is_empty() {
                return Err("its unpacked package is empty".into());
            }
            for main in mains.iter().filter(|m| files.digest(m).is_some()) {
                let file = path.join(super::path(main));
                reader.read(candidate_now(&file), PHP_MAX, HashWant::default()).map_err(|c| c.text())?;
                if header(kind, reader.body()).is_some_and(|h| h.version.as_deref() != Ok(version)) {
                    return Err("its unpacked package states another version".into());
                }
            }
            return Ok(Answer::Loaded(Box::new(Loaded { path, source: Source::OwnCopy, files, hash: Hash::Sha256 })));
        }
        let none = above.join(format!("{version}.none"));
        if self.there(&none)?.is_some() {
            reader.read(candidate_now(&none), 64, HashWant::default()).map_err(|c| c.text())?;
            let date = std::str::from_utf8(reader.body()).ok().map(str::trim).filter(|d| days(d).is_some());
            return Ok(Answer::NotPublished(date.ok_or("its .none file has no date (YYYY-MM-DD)")?.to_string()));
        }
        Ok(Answer::Nothing)
    }
}

/// Days since 1970 of a date "YYYY-MM-DD".
pub(super) fn days(date: &str) -> Option<i64> {
    let mut parts = date.split('-');
    let mut number = |len: usize| parts.next().filter(|p| p.len() == len && p.bytes().all(|b| b.is_ascii_digit()))?.parse::<i64>().ok();
    let (y, m, d) = (number(4)?, number(2)?, number(2)?);
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Howard Hinnant, days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let of_era = y - era * 400;
    let of_year = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    Some(era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468)
}

/// Check the store before the scan of "sites". Everything in it is looked at, only the names are read.
pub(super) fn verify(path: &Path, sites: &[PathBuf], own_sites: bool, now: SystemTime, stopped: &dyn Fn() -> bool) -> Result<(), String> {
    let store = Store::open(path, own_sites)?;
    trust::check("store", path, sites, own_sites, stopped)?;
    store.with_names(now).map(|_| ())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Values {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Sums {
    md5: Option<Values>,
    sha256: Option<Values>,
}

/// The files of a list with the values of both kinds, or why they cannot be used.
struct Entries(Result<BTreeMap<String, Sums>, &'static str>);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Each;
        impl<'de> Visitor<'de> for Each {
            type Value = Entries;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("files with checksums")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Entries, A::Error> {
                let mut files = BTreeMap::new();
                let mut bad = None;
                while let Some(name) = m.next_key::<String>()? {
                    if bad.is_some() {
                        m.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    let sums: Sums = m.next_value()?;
                    bad = if safe(&name) != Some(name.as_str()) {
                        Some("it has a path that is not allowed in a list")
                    } else if files.insert(name, sums).is_some() {
                        Some("it has a path twice")
                    } else if files.len() > ENTRIES_MAX {
                        Some("it has too many files")
                    } else {
                        None
                    };
                }
                Ok(Entries(bad.map_or(Ok(files), Err)))
            }
        }
        d.deserialize_map(Each)
    }
}

#[derive(Deserialize)]
struct List {
    plugin: String,
    version: String,
    files: Entries,
}

/// Parse a list as WordPress.org publishes it for a plugin. An error never repeats text of the list.
pub fn parse_package_list(content: &[u8], name: &str, version: &str) -> Result<(Files, Hash), String> {
    let list: List = serde_json::from_slice(content).map_err(|e| {
        let what = if e.is_eof() { "it is cut off" } else { "it is not a list as WordPress.org publishes it" };
        format!("its list cannot be used: {what} (line {}, column {})", e.line(), e.column())
    })?;
    if list.plugin != name || list.version != version {
        return Err("its list is for another plugin or version".into());
    }
    let bad = |what: &str| format!("its list cannot be used: {what}");
    let entries = list.files.0.map_err(bad)?;
    if entries.is_empty() {
        return Err(bad("it has no files"));
    }
    let hash = if entries.values().all(|s| s.sha256.is_some()) { Hash::Sha256 } else { Hash::Md5 };
    let mut files = Files::default();
    for (path, sums) in entries {
        let values = match if hash == Hash::Sha256 { sums.sha256 } else { sums.md5 } {
            Some(Values::One(v)) => vec![v],
            Some(Values::Many(v)) if (1..=VALUES_MAX).contains(&v.len()) => v,
            _ => return Err(bad("a file has no checksum, or too many")),
        };
        let digests: Option<Vec<Digest>> = values.iter().map(|v| digest(v).filter(|(h, _)| *h == hash).map(|(_, d)| d)).collect();
        files.permit(path.as_bytes(), digests.ok_or_else(|| bad("a checksum is neither MD5 nor SHA-256"))?);
    }
    Ok((files, hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD5: &str = "0123456789abcdef0123456789abcdef";

    fn sha(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn list(files: &str) -> Result<(Files, Hash), String> {
        parse_package_list(format!(r#"{{"plugin":"a","version":"1","source":["x"],"files":{{{files}}}}}"#).as_bytes(), "a", "1")
    }

    #[test]
    fn a_published_list_is_read() {
        let one = format!(
            r#""a.php":{{"md5":"{MD5}","sha256":"{}"}},"b\/r.txt":{{"md5":["{MD5}"],"sha256":["{}","{}"]}}"#,
            sha('a'),
            sha('b'),
            sha('c')
        );
        let (files, hash) = list(&one).unwrap();
        assert_eq!((files.len(), hash), (2, Hash::Sha256));
        assert!(
            files.accepts(b"b/r.txt", &[0xbb; 32]) && files.accepts(b"b/r.txt", &[0xcc; 32]) && !files.accepts(b"b/r.txt", &[0xaa; 32])
        );
        assert!(files.accepts(b"a.php", &[0xaa; 32]) && !files.accepts(b"a.php", &[0xbb; 32]) && !files.accepts(b"c", &[0xaa; 32]));
        assert_eq!(list(&format!(r#""a.php":{{"md5":"{MD5}"}}"#)).unwrap().1, Hash::Md5);
    }

    #[test]
    fn a_damaged_or_hostile_list_is_refused_as_a_whole() {
        let ok = format!(r#"{{"md5":"{MD5}","sha256":"{}"}}"#, sha('a'));
        for path in ["../x", "/etc/passwd", "a/../b", "./a", "a//b", "", "..", "a\\u0000b", "a\\nb", "a\\u001b[2J"] {
            let e = list(&format!(r#""a.php":{ok},"{path}":{ok},"z":{ok}"#)).map(|_| ()).unwrap_err();
            assert!(e.contains("not allowed") && !e.contains("passwd"), "{path}: {e}");
        }
        for twice in [format!(r#""a.php":{ok},"a.php":{ok}"#), format!(r#""a\/b":{ok},"a/b":{ok}"#)] {
            assert!(list(&twice).map(|_| ()).unwrap_err().contains("twice"));
        }
        for files in [
            String::new(),
            r#""a.php":{}"#.into(),
            r#""a.php":{"sha256":[]}"#.into(),
            format!(r#""a.php":{ok},"b":{{"sha256":"{}"}},"c":{{"md5":"{MD5}"}}"#, sha('a')),
            r#""a.php":{"sha256":"xyz"}"#.into(),
            format!(r#""a.php":{{"sha256":"{MD5}"}}"#),
            r#""a.php":{"sha256":5}"#.into(),
            r#""a.php":"secret""#.into(),
            format!(r#""a.php":{{"md5":"{MD5}","md5":"{MD5}"}}"#),
        ] {
            let e = list(&files).map(|_| ()).unwrap_err();
            assert!(!e.contains("secret"), "{e}");
        }
        let whole = format!(r#"{{"plugin":"a","version":"1","files":{{"a.php":{ok}}}}}"#);
        assert!(parse_package_list(whole.as_bytes(), "a", "1").is_ok());
        for n in 0..whole.len() {
            assert!(parse_package_list(&whole.as_bytes()[..n], "a", "1").is_err(), "cut at {n}");
        }
        assert!(parse_package_list(format!("{whole}{whole}").as_bytes(), "a", "1").is_err());
        for (name, version) in [("b", "1"), ("a", "2"), ("A", "1")] {
            assert!(parse_package_list(whole.as_bytes(), name, version).map(|_| ()).unwrap_err().contains("another plugin or version"));
        }
        assert!(parse_package_list("[".repeat(100_000).as_bytes(), "a", "1").is_err());
    }

    #[test]
    fn names_that_become_a_path_are_plain_words() {
        for ok in ["akismet", "_base", "Mooveit-Lite", "a.b", "0"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", ".x", "-x", "a/b", "a b", "a\n", "é", "a%2f", &"x".repeat(201)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn dates_are_counted_in_days() {
        for (d, n) in [("1970-01-01", 0), ("2000-03-01", 11_017), ("2026-12-23", 20_810)] {
            assert_eq!(days(d), Some(n), "{d}");
        }
        for bad in ["", "2026-13-01", "2026-1-1", "2026-12-23x", "2026-12", "-026-12-23", "2026-12-00", "2026-12-23-1"] {
            assert_eq!(days(bad), None, "{bad}");
        }
    }
}
