// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Site of a scanned file: the application around it, or the first directory below the scanned path
// Implements: ADR-014
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — site rule and tests
// =============================================================================
//! Which site a scanned file belongs to, for the report of identical files.
//!
//! The innermost application (WordPress, Joomla, Drupal or PrestaShop, known by the files of its layout) that the file is in;
//! otherwise the first directory below the scanned path, which fits `/var/www/SITE` and `/home/USER`; otherwise
//! the scanned path itself. A start file (`index.php`, `index.html`, `.htaccess`) in the scanned path does not make
//! all of it one site: a `public_html` with a main site often has further sites in its subdirectories, and a web server
//! puts its own `index.html` above them. One site for all would then hide that a file is in several.
//!
//! It only sorts the report: a site can be named wrongly, and anybody who can write a
//! file can make a directory look like an application.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use serde::Serialize;

use crate::intel::cms::layout::LAYOUTS;
use crate::model::FileEntry;

/// How the site was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    Application,
    Directory,
}

pub const RULES: &[&str] = &["application", "directory"];

pub struct Sites<'a> {
    applications: BTreeSet<&'a [u8]>,
    /// Without a slash at the end; the shortest first.
    roots: Vec<&'a [u8]>,
}

fn trimmed(p: &[u8]) -> &[u8] {
    p.strip_suffix(b"/").unwrap_or(p)
}

/// The path of the directory above; none for `/`.
fn parent(p: &[u8]) -> Option<&[u8]> {
    p.iter().rposition(|b| *b == b'/').map(|i| &p[..i])
}

impl<'a> Sites<'a> {
    pub fn new(files: &'a [FileEntry], roots: &'a [PathBuf]) -> Self {
        let mut applications = BTreeSet::new();
        // Layouts that need more files than one: directory and file, and whether it was seen.
        let mut open: Vec<(&[u8], &[&str])> = Vec::new();
        let mut needed: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
        for f in files {
            for l in LAYOUTS {
                let Some(root) = f.path_bytes.strip_suffix(l.version_file.as_bytes()).and_then(|r| r.strip_suffix(b"/")) else { continue };
                if l.also.is_empty() {
                    applications.insert(root);
                } else {
                    needed.extend(l.also.iter().map(|a| ([root, b"/", a.as_bytes()].concat(), false)));
                    open.push((root, l.also));
                }
            }
        }
        if !open.is_empty() {
            for f in files {
                if let Some(seen) = needed.get_mut(&f.path_bytes) {
                    *seen = true;
                }
            }
        }
        let there = |root: &[u8], a: &str| needed.get(&[root, b"/", a.as_bytes()].concat()) == Some(&true);
        applications.extend(open.iter().filter(|(root, also)| also.iter().all(|a| there(root, a))).map(|(root, _)| *root));
        let mut roots: Vec<&[u8]> = roots.iter().map(|r| trimmed(r.as_os_str().as_bytes())).collect();
        roots.sort_by_key(|r| r.len());
        Sites { applications, roots }
    }

    /// The directory of the site and how it was found.
    pub fn of<'p>(&self, path: &'p [u8]) -> (&'p [u8], Rule) {
        let mut at = parent(path);
        while let Some(d) = at {
            if self.applications.contains(d) {
                return (if d.is_empty() { b"/" } else { d }, Rule::Application);
            }
            at = parent(d);
        }
        // The shortest path around the file, so that one site has one name if scanned paths overlap.
        let below = |r: &&&[u8]| path.strip_prefix(**r).is_some_and(|x| x.starts_with(b"/"));
        let site = match self.roots.iter().find(below) {
            // The scanned path is the file itself.
            None => parent(path).unwrap_or(path),
            Some(r) => match path[r.len() + 1..].iter().position(|b| *b == b'/') {
                Some(i) => &path[..r.len() + 1 + i],
                None => &path[..r.len()],
            },
        };
        (if site.is_empty() { b"/" } else { site }, Rule::Directory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Disposition, FileResult};

    fn entry(p: &str) -> FileEntry {
        let mut r = FileResult::new(p.into(), false, 1, Disposition::Scanned, vec![], vec![], false, 0);
        r.path_bytes = p.as_bytes().to_vec();
        FileEntry::of(&r)
    }

    #[test]
    fn the_innermost_application_or_the_first_directory_below_the_scanned_path() {
        let files: Vec<FileEntry> = ["/www/a/wp-includes/version.php", "/www/a/blog/wp-includes/version.php", "/www/c/x"].map(entry).into();
        let roots = [PathBuf::from("/www/c"), PathBuf::from("/www/"), PathBuf::from("/single.txt")];
        let s = Sites::new(&files, &roots);
        for (path, site, rule) in [
            ("/www/a/index.php", "/www/a", Rule::Application),
            ("/www/a/blog/wp-content/x.php", "/www/a/blog", Rule::Application),
            ("/www/ab/index.php", "/www/ab", Rule::Directory),
            ("/www/c/deep/er/x.php", "/www/c", Rule::Directory),
            ("/www/top.php", "/www", Rule::Directory),
            ("/single.txt", "/", Rule::Directory),
        ] {
            assert_eq!(s.of(path.as_bytes()), (site.as_bytes(), rule), "{path}");
        }
        let all = [PathBuf::from("/")];
        assert_eq!(Sites::new(&[], &all).of(b"/home/u/x"), (&b"/home"[..], Rule::Directory));
    }

    /// A main site with further sites in its subdirectories: a start file above them does not join them.
    #[test]
    fn a_start_file_in_the_scanned_path_does_not_join_the_sites_below() {
        let paths = ["index.php", "index.html", ".htaccess", "one/index.php", "two/index.php", "three/index.html"];
        let files: Vec<FileEntry> = paths.map(|p| entry(&format!("/home/u/public_html/{p}"))).into();
        let roots = [PathBuf::from("/home/u/public_html")];
        let sites = Sites::new(&files, &roots);
        let found: BTreeSet<_> = files.iter().map(|f| sites.of(&f.path_bytes).0).collect();
        assert_eq!(found.len(), 4, "the main site and three others");
    }

    /// A layout that is known by several files needs all of them.
    #[test]
    fn a_part_of_an_application_is_no_application() {
        for l in LAYOUTS.iter().filter(|l| !l.also.is_empty()) {
            let one = entry(&format!("/www/s/app/{}", l.version_file));
            let roots = [PathBuf::from("/www")];
            assert_eq!(Sites::new(std::slice::from_ref(&one), &roots).of(b"/www/s/app/x").1, Rule::Directory);
            let mut all = vec![one];
            all.extend(l.also.iter().map(|a| entry(&format!("/www/s/app/{a}"))));
            assert_eq!(Sites::new(&all, &roots).of(b"/www/s/app/x"), (&b"/www/s/app"[..], Rule::Application));
        }
    }

    #[test]
    fn the_name_in_reports_is_the_name_in_json() {
        assert_eq!([Rule::Application, Rule::Directory].map(|r| serde_json::to_value(r).unwrap()).to_vec(), RULES);
    }
}
