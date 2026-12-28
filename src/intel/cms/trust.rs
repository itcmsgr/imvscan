// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Who may write what a site is compared with: owner, permissions and links of the store and of every reference
// Implements: ADR-014, SEC-009, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — trust rules and unit tests
// =============================================================================
//! Whoever can write a reference decides what is called VERIFIED. So the store and every reference must
//! belong to root or to one owner who does not own the site, and nobody else may be able to write them.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const ENTRIES_MAX: usize = 1_000_000;
const DEPTH_MAX: usize = 64;

/// What the trust rules look at.
#[derive(Debug, Clone, Copy)]
pub(super) struct Meta {
    pub uid: u32,
    mode: u32,
    /// None: neither a regular file nor a directory.
    pub directory: Option<bool>,
}

pub(super) fn meta(path: &Path) -> Result<Meta, String> {
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let directory = if m.is_dir() { Some(true) } else { m.is_file().then_some(false) };
    Ok(Meta { uid: m.uid(), mode: m.mode(), directory })
}

/// Why something in a reference of "owner", or a directory "above" it, cannot be trusted.
pub(super) fn distrust(m: &Meta, owner: u32, above: bool) -> Option<String> {
    if m.directory.is_none() {
        return Some("it is neither a file nor a directory; links are not followed here".into());
    }
    if m.uid != 0 && m.uid != owner {
        return Some(format!("it belongs to uid {}, not to root or the owner of the reference", m.uid));
    }
    let sticky = above && m.mode & 0o1000 != 0;
    (m.mode & 0o022 != 0 && !sticky).then(|| format!("group or others can write it (mode {:04o})", m.mode & 0o7777))
}

/// Why a reference ("what") of "owner" cannot be used for a site of "site". Root owns every site anyway.
pub(super) fn same_owner(what: &str, owner: u32, site: u32) -> Option<String> {
    (owner != 0 && owner == site)
        .then(|| format!("the {what} belongs to uid {owner}, as the scanned site does, so the site could change it. As root, copy it to a directory that only root can write, and give that path"))
}

/// The same for the directory of a site.
pub(super) fn same_owner_as(what: &str, owner: u32, site: &Path) -> Option<String> {
    match meta(site) {
        Ok(m) => same_owner(what, owner, m.uid),
        Err(_) => Some("the owner of the site is not known".into()),
    }
}

/// Check a store or reference before the scan of "sites": everything in it is looked at, nothing is read.
/// "own_sites": its owner may also own a site. A stop is no statement about it.
pub(super) fn check(what: &str, path: &Path, sites: &[PathBuf], own_sites: bool, stopped: &dyn Fn() -> bool) -> Result<(), String> {
    let named = |p: &Path, why: String| format!("{}: {why}", p.display());
    let root = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
    // A link on the way could lead somewhere else after this check.
    for p in std::path::absolute(path).map_err(|e| e.to_string())?.ancestors() {
        if std::fs::symlink_metadata(p).map_err(|e| named(p, e.to_string()))?.is_symlink() {
            return Err(named(p, format!("this is a link; give the path without links: {}", root.display())));
        }
    }
    let owner = meta(&root)?.uid;
    for above in root.ancestors().skip(1) {
        if let Some(why) = distrust(&meta(above)?, owner, true) {
            return Err(named(above, why));
        }
    }
    let mut open = vec![(root, 0)];
    let mut entries = 0;
    while let Some((p, depth)) = open.pop() {
        entries += 1;
        if stopped() {
            return Ok(());
        }
        if entries > ENTRIES_MAX || depth > DEPTH_MAX {
            return Err("it has too many files or directories".into());
        }
        let m = meta(&p)?;
        if let Some(why) = distrust(&m, owner, false) {
            return Err(named(&p, why));
        }
        if m.directory == Some(true) {
            for e in std::fs::read_dir(&p).map_err(|e| named(&p, e.to_string()))? {
                open.push((e.map_err(|e| named(&p, e.to_string()))?.path(), depth + 1));
            }
        }
    }
    for site in sites.iter().filter(|_| !own_sites) {
        if let Some(why) = meta(site).ok().and_then(|m| same_owner(what, owner, m.uid)) {
            return Err(format!("{why} ({})", site.display()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_root_and_the_owner_of_a_reference_may_write_it() {
        let m = |uid, mode, directory| Meta { uid, mode, directory };
        for ok in [m(0, 0o100644, Some(false)), m(7, 0o40755, Some(true)), m(7, 0o100600, Some(false))] {
            assert_eq!(distrust(&ok, 7, false), None);
        }
        for bad in [
            m(8, 0o100644, Some(false)),
            m(7, 0o100664, Some(false)),
            m(0, 0o100646, Some(false)),
            m(7, 0o41777, Some(true)),
            m(0, 0o755, None),
        ] {
            assert!(distrust(&bad, 7, false).is_some(), "{bad:?}");
        }
        // /tmp above it is accepted, a directory that others can rename in is not.
        assert!(distrust(&m(0, 0o41777, Some(true)), 7, true).is_none() && distrust(&m(0, 0o40777, Some(true)), 7, true).is_some());
        assert!(
            same_owner("store", 7, 7).is_some()
                && same_owner("store", 7, 8).is_none()
                && same_owner("store", 0, 0).is_none()
                && same_owner("store", 0, 7).is_none()
        );
    }
}
