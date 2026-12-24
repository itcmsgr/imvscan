// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: What database files of a provider need, measured on the files themselves before they are switched on
// Implements: ADR-037, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — measurement of provider databases
// =============================================================================
//! Every number comes from loading the files with the code that a scan uses. Nothing is stored, imported or
//! activated, so that an interrupted measurement leaves everything as it was.
//!
//! Each file is loaded alone, the smallest first and YARA rules last, because their compiler stays in memory; then
//! all of them together. The memory is the highest use of
//! this process until the end of that load, less what it used before the first one. A load can only need less
//! than that, for example when a larger file came before it, so the number is an upper limit.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::platform::failure::fault_point;
use crate::platform::{file_len, open_regular, peak_rss_bytes, rss_bytes};
use crate::signatures::{Format, LoadError, Source, load_sources};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cost {
    pub size_bytes: u64,
    /// Signatures in the files, also those that iMVScan cannot use.
    pub signatures: u64,
    pub usable: u64,
    /// Entries of exclusion lists; they are not signatures.
    pub exclusions: u64,
    /// Upper limit of the memory while loading. None: the system does not say.
    pub memory_bytes: Option<u64>,
    pub load_ms: u64,
}

/// Name of a file and its place, or why there is none.
pub type Wanted = (String, Result<PathBuf, String>);

#[derive(Debug)]
pub struct Costs {
    /// In the order of the question; an error says why there is no measurement.
    pub files: Vec<(String, Result<Cost, String>)>,
    /// All measured files loaded together. None: there are fewer than two.
    pub together: Option<Result<Cost, String>>,
}

fn load(provider: &str, paths: &[&Path], before: Option<u64>) -> Result<Cost, LoadError> {
    let source = |p: &&Path| {
        let format = Format::detect(p).ok_or_else(|| LoadError("the format is not known".into()))?;
        Ok(Source { provider: provider.into(), path: p.to_path_buf(), format })
    };
    let sources = paths.iter().map(source).collect::<Result<Vec<_>, LoadError>>()?;
    let t = Instant::now();
    let rules = load_sources(&sources, Vec::new(), &BTreeSet::new())?;
    let load_ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
    let memory_bytes = before.and_then(|b| Some(peak_rss_bytes()?.saturating_sub(b)));
    let c = &rules.coverage.sources;
    if let Some(e) = c.iter().find_map(|s| s.error.as_ref()) {
        return Err(LoadError(e.clone()));
    }
    Ok(Cost {
        size_bytes: c.iter().map(|s| s.original_bytes).sum(),
        signatures: c.iter().map(|s| s.received()).sum(),
        usable: c.iter().map(|s| s.native_supported).sum(),
        exclusions: c.iter().map(|s| s.exclusion_entries).sum(),
        memory_bytes,
        load_ms,
    })
}

fn size_of(p: &Path) -> std::io::Result<u64> {
    file_len(&open_regular(p, false)?)
}

pub fn measure(provider: &str, wanted: &[Wanted]) -> Costs {
    let mut order: Vec<(bool, u64, usize, &Path)> = Vec::new();
    let mut files: Vec<(String, Result<Cost, String>)> = Vec::new();
    for (i, (name, place)) in wanted.iter().enumerate() {
        let size = place.as_ref().map_err(String::clone).and_then(|p| size_of(p).map_err(|e| e.to_string()));
        if let (Ok(p), Ok(m)) = (place, &size) {
            order.push((Format::detect(p) == Some(Format::Yara), *m, i, p));
        }
        files.push((name.clone(), Err(size.err().unwrap_or_default())));
    }
    order.sort();
    let before = rss_bytes();
    let mut measured = Vec::new();
    for (.., i, p) in &order {
        files[*i].1 = load(provider, &[p], before).map_err(|e| e.0);
        if files[*i].1.is_ok() {
            measured.push(*p);
        }
        fault_point("database_measured");
    }
    let together = (measured.len() > 1).then(|| load(provider, &measured, before).map_err(|e| e.0));
    Costs { files, together }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wanted(dir: &Path, name: &str, text: &str) -> Wanted {
        std::fs::write(dir.join(name), text).unwrap();
        (name.into(), Ok(dir.join(name)))
    }

    #[test]
    fn numbers_come_from_the_files_and_nothing_is_invented() {
        let dir = crate::private_dir::PrivateDir::new("cost");
        let hashes: String = (0..50).map(|i| format!("{i:032x}:{}:Invented.H{i}\n", 100 + i)).collect();
        let size = hashes.len() as u64;
        let w = [
            wanted(&dir, "b.hdb", &hashes),
            ("absent.ndb".into(), Err("not here".into())),
            // One usable, one for a target that is not run.
            wanted(&dir, "a.ndb", "Invented.A:0:*:696e76656e746564\nInvented.B:1:*:696e76656e746564\n"),
            wanted(&dir, "x.xyz", "x"),
            ("gone.ndb".into(), Ok(dir.join("gone.ndb"))),
        ];
        let c = measure("test", &w);
        assert_eq!(c.files.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["b.hdb", "absent.ndb", "a.ndb", "x.xyz", "gone.ndb"]);
        let b = c.files[0].1.as_ref().unwrap();
        assert_eq!((b.signatures, b.usable, b.exclusions, b.size_bytes), (50, 50, 0, size));
        assert_eq!(c.files[1].1, Err("not here".into()));
        let a = c.files[2].1.as_ref().unwrap();
        assert_eq!((a.signatures, a.usable), (2, 1));
        assert!(c.files[3].1.is_err() && c.files[4].1.is_err());
        let all = c.together.unwrap().unwrap();
        assert_eq!((all.signatures, all.usable), (52, 51));
        assert!(all.memory_bytes.is_some() && all.memory_bytes >= b.memory_bytes);
    }

    #[test]
    fn one_file_has_no_sum_and_no_file_has_no_number() {
        assert!(measure("test", &[]).together.is_none());
        let c = measure("test", &[("a.ndb".into(), Err("not downloaded yet".into()))]);
        assert!(c.together.is_none() && c.files[0].1.is_err());
    }
}
