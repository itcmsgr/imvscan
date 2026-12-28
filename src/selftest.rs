// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Self-test: the scan job on synthetic rules and files in a private temporary directory, and whether the installed rules load
// Implements: ADR-011, ADR-014, ADR-044
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — self-test implementation
// =============================================================================
//! `imvscan selftest`: proves that the detection of this program works, without the server's files.
//!
//! It runs the same job as a scan ([`crate::scanjob::run`]) with a few synthetic rules on synthetic files in
//! a private temporary directory. A job with a rules directory and without application paths is
//! stateless: it has no record, cache, stored report, metrics or lock to write to. The installed rules are
//! only read and loaded, never compiled or activated.
//!
//! What a passed test means: this program can load rules, match a hash, a literal and a YARA rule, leaves
//! similar files alone, and reports with the right exit codes. It says nothing about malware on the server
//! and nothing about what the installed rules detect.

use std::path::Path;

use serde::Serialize;

use crate::config::Config;
use crate::generation;
use crate::platform::paths::Paths;
use crate::platform::{CancelToken, StopReason};
use crate::private_dir::PrivateDir;
use crate::reporting::{
    EXIT_COMPLETE_NO_MATCH, EXIT_CONFIG, EXIT_INCOMPLETE, EXIT_INTERNAL, EXIT_REVIEW, ScanReport, active_rules, compare, html,
};
use crate::scanjob::{self, Request, Rules};

/// Time limit of each scan of the test.
const SCAN_MAX_S: u64 = 30;
/// Size limit for the rules in the test; the file of the exit-code test is one byte larger.
const BODY_MAX: usize = 64 * 1024;

/// The one sentence that every output carries.
pub const MEANING: &str = "A passed test proves that this scanner works on test files. It says nothing about malware on this server.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    Passed,
    Failed,
    /// Not run, because an earlier step failed or the test was interrupted.
    NotRun,
}

#[derive(Debug, Serialize)]
pub struct Step {
    pub step: &'static str,
    pub status: Status,
    pub detail: String,
}

/// The rules that a normal scan of this installation uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InstalledStatus {
    /// The active generation was read, its digests were equal, and it was loaded.
    Active,
    /// No generation is active yet; the next scan prepares the included rules.
    NotPrepared,
    /// A scan would be refused.
    Failed,
    NotChecked,
}

#[derive(Debug, Serialize)]
pub struct Installed {
    pub status: InstalledStatus,
    pub generation: Option<String>,
    pub rules_active: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Selftest {
    pub result: Status,
    pub engine: Status,
    pub steps: Vec<Step>,
    pub installed_rules: Installed,
    pub interrupted: bool,
    pub exit_code: i32,
    pub meaning: &'static str,
}

/// Every step, in order.
pub const STEPS: &[&str] = &[
    "private_directory",
    "engine_start",
    "rule_loading",
    "hash_match",
    "literal_match",
    "yara_match",
    "test_file",
    "negative_control",
    "report",
    "exit_codes",
];

/// SHA-256 of "abc" (FIPS 180-2, appendix B.1): a known answer, not computed here.
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const LITERAL: &str = "IMVSCAN-SELFTEST-LITERAL-7F3A";
const YARA: &str = "IMVSCAN-SELFTEST-YARA-91C4";

/// Files that must match, with the rule that must name them.
const POSITIVE: &[(&str, &str, &str)] = &[
    ("hash_match", "hash.txt", "Selftest.Hash"),
    ("literal_match", "literal.txt", "Selftest.Literal"),
    ("yara_match", "yara.txt", "Selftest_Yara"),
];

fn put(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    let p = dir.join(name);
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    crate::platform::write_atomic(&p, data)
}

fn fixtures(dir: &Path) -> std::io::Result<()> {
    let hex: String = LITERAL.bytes().map(|b| format!("{b:02x}")).collect();
    put(dir, "rules/selftest.hsb", format!("{ABC_SHA256}:3:Selftest.Hash\n").as_bytes())?;
    put(dir, "rules/selftest.ndb", format!("Selftest.Literal:0:*:{hex}\n").as_bytes())?;
    let yara = format!("rule Selftest_Yara {{\n  strings: $a = \"{YARA}\"\n  condition: #a == 2 and filesize < 1KB\n}}\n");
    put(dir, "rules/selftest.yar", yara.as_bytes())?;

    put(dir, "match/hash.txt", b"abc")?;
    put(dir, "match/literal.txt", format!("text {LITERAL} text\n").as_bytes())?;
    put(dir, "match/yara.txt", format!("{YARA} {YARA}\n").as_bytes())?;
    put(dir, "match/eicar.com", &crate::model::eicar_text())?;
    // Each of these fails one condition of one rule.
    put(dir, "control/hash.txt", b"abd")?;
    put(dir, "control/literal.txt", format!("text {} text\n", LITERAL.replace("7F3A", "7F3B")).as_bytes())?;
    put(dir, "control/yara.txt", format!("{YARA}\n").as_bytes())?;
    put(dir, "control/plain.txt", b"An ordinary text file.\n")?;
    put(dir, "large/large.bin", &vec![b'.'; BODY_MAX + 1])
}

/// Runs the test. `paths`: the installation whose rules are loaded, or why it is not known.
pub fn run(paths: Result<&Paths, String>, now: &str, cancel: &CancelToken) -> Selftest {
    let mut steps: Vec<Step> = Vec::new();
    let no_directory = engine(&mut steps, cancel, fixtures).is_err();
    for s in &STEPS[steps.len()..] {
        steps.push(Step { step: s, status: Status::NotRun, detail: "not run".into() });
    }
    let interrupted = |c: &CancelToken| c.requested().is_some_and(|x| StopReason::from_code(x) != StopReason::Deadline);
    let engine = if steps.iter().any(|s| s.status == Status::Failed) {
        Status::Failed
    } else if steps.iter().any(|s| s.status == Status::NotRun) {
        Status::NotRun
    } else {
        Status::Passed
    };
    let installed_rules = if interrupted(cancel) {
        Installed { status: InstalledStatus::NotChecked, generation: None, rules_active: None, detail: "interrupted".into() }
    } else {
        installed(paths, now)
    };
    let interrupted = interrupted(cancel);
    let (result, exit_code) = if interrupted {
        (Status::NotRun, EXIT_INCOMPLETE)
    } else if no_directory {
        (Status::Failed, EXIT_CONFIG)
    } else if engine != Status::Passed {
        (Status::Failed, EXIT_INTERNAL)
    } else if installed_rules.status == InstalledStatus::Failed {
        (Status::Failed, EXIT_CONFIG)
    } else {
        (Status::Passed, EXIT_COMPLETE_NO_MATCH)
    };
    Selftest { result, engine, steps, installed_rules, interrupted, exit_code, meaning: MEANING }
}

/// The steps up to the first that makes the rest impossible. `Err`: no private directory.
fn engine(steps: &mut Vec<Step>, cancel: &CancelToken, fixtures: fn(&Path) -> std::io::Result<()>) -> Result<(), ()> {
    fn add(steps: &mut Vec<Step>, ok: bool, detail: String) -> bool {
        let step = STEPS[steps.len()];
        steps.push(Step { step, status: if ok { Status::Passed } else { Status::Failed }, detail });
        ok
    }
    // Removed with its content when this function returns, whichever way.
    let dir = match PrivateDir::try_new("selftest").and_then(|d| fixtures(&d).map(|()| d)) {
        Ok(d) => d,
        Err(e) => {
            add(steps, false, format!("cannot create the test files in the temporary directory: {e}"));
            return Err(());
        }
    };
    add(steps, true, "test files written to a private temporary directory".into());

    let mut cfg = Config::default();
    cfg.scan.workers = 1;
    cfg.scan.max_body_size = BODY_MAX;
    cfg.scan.max_duration_s = SCAN_MAX_S;
    let rules = dir.join("rules");
    let scan = |sub: &str| -> Result<ScanReport, String> {
        let req = Request {
            paths: None,
            config: &cfg,
            rules: Rules::Dir(&rules),
            roots: vec![dir.join(sub)],
            full: false,
            all_files: true,
            cms: Default::default(),
            baseline: None,
            duplicates: None,
            observations: false,
            php_analysis: false,
            cancel: cancel.clone(),
            wait_admission: std::time::Duration::ZERO,
            say: |_| (),
            progress: None,
        };
        let r = scanjob::run(req).map_err(|e| e.to_string())?.report;
        match &r.interrupted {
            Some(i) => Err(format!("stopped: {}", i.reason)),
            None => Ok(r),
        }
    };
    let stopped = || cancel.requested().is_some_and(|c| StopReason::from_code(c) != StopReason::Deadline);

    let found = match scan("match") {
        Ok(r) => r,
        Err(_) if stopped() => return Ok(()),
        Err(e) => {
            add(steps, false, e);
            return Ok(());
        }
    };
    add(steps, true, format!("{} files scanned", found.counts.files_scanned));
    let active = crate::signatures::load_dir(&rules).map(|r| active_rules(&r)).unwrap_or(0);
    add(steps, active == 3 && found.rule_coverage.rules_active == 3, format!("{active} of 3 test rules active"));
    let file = |r: &ScanReport, name: &str| r.files.iter().find(|f| f.path.ends_with(name)).cloned();
    for (_, name, rule) in POSITIVE {
        let got: Vec<String> = file(&found, name).map(|f| f.findings.iter().map(|x| x.rule_name.clone()).collect()).unwrap_or_default();
        let ok = got == [*rule];
        add(steps, ok, if ok { format!("found by {rule}") } else { format!("expected {rule}, got {got:?}") });
    }
    let t = file(&found, "eicar.com").is_some_and(|f| f.test_file.is_some() && f.findings.is_empty());
    add(steps, t, if t { "EICAR test file recognised".into() } else { "EICAR test file not recognised".into() });

    let control = match scan("control") {
        Ok(r) => r,
        Err(_) if stopped() => return Ok(()),
        Err(e) => {
            add(steps, false, e);
            return Ok(());
        }
    };
    let (n, hits) = (control.counts.files_scanned, control.counts.files_detected + control.counts.files_test);
    add(steps, n == 4 && hits == 0, format!("{hits} of {n} similar files matched"));

    // The report as every reader gets it: JSON, read back, and the HTML page made from it.
    let none = compare::Comparison { baseline: compare::NO_BASELINE, previous_scan_id: None, previous_completed_at: None, changes: None };
    let made = serde_json::to_string(&found).ok().and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok()).is_some_and(|v| {
        let page = html::page(&v, &none, &[]);
        v["counts"]["files_detected"] == 3
            && v["counts"]["files_test"] == 1
            && page.contains("Detected files (3)")
            && page.contains(crate::model::TEST_FILE_LABEL)
    });
    add(
        steps,
        made,
        if made { "JSON and HTML report agree with the scan".into() } else { "the report does not agree with the scan".into() },
    );

    let (test, large) = match (scan("match/eicar.com"), scan("large")) {
        (Ok(a), Ok(b)) => (a, b),
        _ if stopped() => return Ok(()),
        (a, b) => {
            add(steps, false, [a.err(), b.err()].into_iter().flatten().collect::<Vec<_>>().join("; "));
            return Ok(());
        }
    };
    let got = [control.exit_code, found.exit_code, test.exit_code, large.exit_code];
    let want = [EXIT_COMPLETE_NO_MATCH, EXIT_REVIEW, EXIT_REVIEW, EXIT_INCOMPLETE];
    add(steps, got == want, format!("no match {}, detected {}, test file {}, incomplete {}", got[0], got[1], got[2], got[3]));
    Ok(())
}

fn installed(paths: Result<&Paths, String>, now: &str) -> Installed {
    let out = |status, generation, rules_active, detail: String| Installed { status, generation, rules_active, detail };
    let p = match paths {
        Ok(p) => p,
        Err(e) => return out(InstalledStatus::Failed, None, None, e),
    };
    match generation::current(p) {
        Ok(Some(id)) => match generation::load(p, Some(&id)) {
            Ok(l) => match active_rules(&l.rules) {
                // Also when no provider of the generation may be used now: a scan is refused then too.
                0 => out(InstalledStatus::Failed, Some(id), Some(0), "no rule that may be used now; every scan is refused".into()),
                n => out(InstalledStatus::Active, Some(id), Some(n), format!("{n} rules loaded")),
            },
            Err(e) => out(InstalledStatus::Failed, Some(id), None, e.to_string()),
        },
        Ok(None) => match generation::first_scan_prepares(p, now) {
            Ok(true) => out(InstalledStatus::NotPrepared, None, None, "the first scan prepares the included rules".into()),
            Ok(false) => {
                out(InstalledStatus::Failed, None, None, "no active rules, and no included rules that a scan could prepare".into())
            }
            Err(e) => out(InstalledStatus::Failed, None, None, e.to_string()),
        },
        Err(e) => out(InstalledStatus::Failed, None, None, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The steps that fail with these fixtures.
    fn failed(fixtures: fn(&Path) -> std::io::Result<()>) -> Vec<&'static str> {
        let mut steps = Vec::new();
        engine(&mut steps, &CancelToken::new(), fixtures).unwrap();
        steps.iter().filter(|s| s.status == Status::Failed).map(|s| s.step).collect()
    }

    /// A self-test that cannot fail proves nothing: each fault makes the step fail that is there for it.
    #[test]
    fn every_fault_is_found_by_its_step() {
        assert_eq!(failed(fixtures), [""; 0]);
        let got = failed(|d| fixtures(d).and_then(|()| std::fs::remove_file(d.join("rules/selftest.hsb"))));
        assert_eq!(got, ["rule_loading", "hash_match", "report"]);
        let got = failed(|d| fixtures(d).and_then(|()| put(d, "match/literal.txt", b"nothing")));
        assert_eq!(got, ["literal_match", "report"]);
        let got = failed(|d| fixtures(d).and_then(|()| put(d, "match/yara.txt", YARA.as_bytes())));
        assert_eq!(got, ["yara_match", "report"]);
        let got = failed(|d| fixtures(d).and_then(|()| put(d, "match/eicar.com", b"no test file")));
        assert_eq!(got, ["test_file", "report", "exit_codes"]);
        // A rule that also matches the similar file.
        let got = failed(|d| fixtures(d).and_then(|()| put(d, "control/literal.txt", LITERAL.as_bytes())));
        assert_eq!(got, ["negative_control", "exit_codes"]);
        let got = failed(|d| fixtures(d).and_then(|()| put(d, "large/large.bin", b"small")));
        assert_eq!(got, ["exit_codes"]);
        let got = failed(|d| fixtures(d).and_then(|()| std::fs::remove_dir_all(d.join("rules"))));
        assert_eq!(got, ["engine_start"]);
    }
}
