// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Version output: commit, tree and state of the build, recorded or UNKNOWN
// Implements: ADR-028
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — test of the version output
// =============================================================================

use std::process::Command;

fn version(args: &[&str]) -> String {
    // Values in the environment of the running program must change nothing, and no other program can be found.
    let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
        .arg("version")
        .args(args)
        .env_clear()
        .envs([
            ("IMVSCAN_BUILD_COMMIT", "f".repeat(40).as_str()),
            ("IMVSCAN_BUILD_STATE", "CLEAN"),
            ("LC_ALL", "el_GR.UTF-8"),
            ("PATH", ""),
        ])
        .output()
        .unwrap();
    assert!(o.status.success() && o.stderr.is_empty());
    String::from_utf8(o.stdout).unwrap()
}

#[test]
fn all_forms_show_the_same_build() {
    let j: serde_json::Value = serde_json::from_str(&version(&["--json"])).unwrap();
    let v = version(&["--verbose"]);
    let lines: Vec<(&str, &str)> = v.lines().map(|l| l.split_once(": ").unwrap()).collect();
    let fields = [
        ("Product", "product"),
        ("Version", "version"),
        ("Commit", "commit"),
        ("Tree identity", "tree_identity"),
        ("Build state", "build_state"),
        ("Target", "target"),
        ("Compiler", "compiler"),
        ("Profile", "profile"),
    ];
    assert_eq!(lines, fields.map(|(label, key)| (label, j[key].as_str().unwrap())));
    let commit = j["commit"].as_str().unwrap();
    let start = &commit[..commit.len().min(12)];
    assert!(version(&[]).contains(&format!(", commit {start}")), "{}", version(&[]));
}

/// The tests are built without the packaging script.
#[test]
fn a_build_that_recorded_nothing_says_unknown() {
    if option_env!("IMVSCAN_BUILD_COMMIT").is_none() {
        assert!(version(&[]).ends_with(", commit UNKNOWN)\n"));
        assert_eq!(version(&["--verbose"]).matches(": UNKNOWN\n").count(), 6);
    }
}
