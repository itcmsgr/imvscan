// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: checksum list of a CMS release
// Implements: SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: checksum list of a CMS release (hostile file from outside).
//! Properties: no panic; every path that is accepted stays inside the application.
#![no_main]

use imvscan::intel::cms::reference::parse_list;
use imvscan::intel::cms::store::parse_package_list;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((files, _)) = parse_package_list(data, "a", "1") {
        for (path, _) in files.iter() {
            assert!(!path.starts_with(b"/") && path.split(|c| *c == b'/').all(|p| !matches!(p, b"" | b"." | b"..")), "unsafe path accepted");
        }
    }
    let Ok((id, files)) = parse_list(data) else { return };
    assert!(id.layout().is_some_and(|l| files.contains(l.version_file.as_bytes())), "a list without its version file was accepted");
    for (path, _) in files.iter() {
        assert!(!path.starts_with(b"/") && path.split(|c| *c == b'/').all(|p| !matches!(p, b"" | b"." | b"..")), "unsafe path accepted");
    }
});
