// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Same result in several languages, regional settings and time zones: the short form of the locale matrix
// Implements: ADR-014, ADR-044
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — locale independence test
// =============================================================================
//! The result of the scanner does not depend on language, regional settings or time zone (INV-LOC-01). The work is
//! done by `scripts/ci/locale-matrix.py`; `make locale-matrix` runs it with every locale and time zone.

use std::path::Path;
use std::process::Command;

#[path = "support/private_dir.rs"]
mod private_dir;

#[test]
fn results_do_not_depend_on_the_locale_or_the_time_zone() {
    let tmp = private_dir::PrivateDir::new("locale");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/ci/locale-matrix.py");
    let run = |args: &[&str]| {
        let o = Command::new("python3").arg("-I").arg(&script).args(args).env(private_dir::TMPDIR, tmp.join("")).output().unwrap();
        (o.status.code(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    let (c, o) = run(&["self-test"]);
    assert_eq!(c, Some(0), "{o}");
    let (c, o) = run(&["run", "--bin", env!("CARGO_BIN_EXE_imvscan")]);
    // This host has no other locale: said here, and no pass of the matrix. A release needs `make locale-matrix`.
    if c == Some(2) && o.contains("NOT USABLE") {
        eprintln!("SKIPPED: {o}");
        return;
    }
    assert!(c == Some(0) && o.contains("locale-matrix: PASS"), "{o}");
}
