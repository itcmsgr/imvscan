// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Owner names of detected files from the local user database, without a name service lookup
// Implements: ADR-044, ADR-053
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — local user lookup and tests
// =============================================================================
//! Owner names of detected files, from the local user database (`/etc/passwd`).
//!
//! Only that file is read: no name service is asked, because a lookup could open a network
//! connection or load a plug-in, and the scanner does neither. An account that exists only in a
//! directory service has no name in the report, only its uid.

use std::collections::BTreeMap;
use std::io::Read;

use crate::model::FileResult;

const PASSWD: &str = "/etc/passwd";
/// Bound on what is read of the user database.
const PASSWD_MAX: u64 = 16 * 1024 * 1024;

/// uid → name; the first entry of a uid counts, malformed lines are ignored.
fn parse_passwd(text: &str) -> BTreeMap<u32, String> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        let mut f = l.split(':');
        let (Some(name), Some(_), Some(uid)) = (f.next(), f.next(), f.next()) else { continue };
        if let (false, Ok(uid)) = (name.is_empty(), uid.parse()) {
            m.entry(uid).or_insert_with(|| name.to_string());
        }
    }
    m
}

/// Fill in the owner names of the detected files of a report. The user database is read once,
/// and only when a file needs it; an unreadable one leaves the names unknown.
pub fn resolve_owners(files: &mut [FileResult]) {
    let mut owners = files.iter_mut().filter_map(|f| f.details.as_mut()).map(|d| &mut d.owner).peekable();
    if owners.peek().is_none() {
        return;
    }
    let mut raw = Vec::new();
    let read = std::fs::File::open(PASSWD).and_then(|f| f.take(PASSWD_MAX).read_to_end(&mut raw));
    if read.is_err() {
        return;
    }
    let users = parse_passwd(&String::from_utf8_lossy(&raw));
    for o in owners {
        o.user = users.get(&o.uid).cloned();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_first_entry_counts_and_malformed_lines_are_ignored() {
        let m = parse_passwd("root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0::/:\n\n:x:5:5::/:\nbad\nweb:x:33:33\nneg:x:-1:0\n+::::::\n");
        assert_eq!(m, BTreeMap::from([(0, "root".to_string()), (33, "web".to_string())]));
    }
}
