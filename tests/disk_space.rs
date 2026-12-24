// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Free-space checks: scans and compiles that fit run, what does not fit does not start and changes nothing, imports wait, levels can be set
// Implements: ADR-072
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — free-space tests with injected values
// =============================================================================
//! What happens when the disk with the state gets full: a scan runs as long as its report and record fit, a compile as
//! long as the new rules fit, an import waits earlier. Free and total space are given by fault injection.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const MIB: u64 = 1 << 20;
/// A large disk: 1 % of it is 20 GiB.
const LARGE: u64 = 2000 << 30;

struct Root(PrivateDir);

impl Root {
    fn new(tag: &str) -> Self {
        let r = Root(PrivateDir::new(tag));
        r.w("etc/imvscan/rules.d/own.ndb", "Test.Disk:0:*:4d41524b45522d4449534b\n");
        r.w("tree/a.txt", "nothing");
        r.w("usr/share/imvscan/feeds/synth.toml", PROVIDER);
        r.w("etc/imvscan/feeds.d/synth.toml", ADMIN);
        r.w("in/a.ndb", "Synth.Sig:0:*:4d41524b45522d53594e5448\n");
        r
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, text: &str) {
        fs::create_dir_all(self.p(rel).parent().unwrap()).unwrap();
        fs::write(self.p(rel), text).unwrap();
    }
    /// Exit code and stderr of a command that sees `free` of `total` bytes.
    fn run(&self, (free, total): (u64, u64), args: &[&str]) -> (i32, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.arg("--root").arg(self.p("")).args(args).env("IMVSCAN_FAULT", format!("space:{free}:{total}"));
        let o = c.output().unwrap();
        (o.status.code().unwrap(), String::from_utf8(o.stderr).unwrap())
    }
    fn scan(&self, space: (u64, u64)) -> (i32, String) {
        self.run(space, &["scan", self.p("tree").to_str().unwrap()])
    }
    fn import(&self, space: (u64, u64)) -> (i32, String) {
        self.run(space, &["feeds", "import", "synth", self.p("in").to_str().unwrap()])
    }
    fn entries(&self, rel: &str) -> usize {
        fs::read_dir(self.p(rel)).map_or(0, |d| d.count())
    }
}

const PROVIDER: &str = r#"
[provider]
id = "synth"
name = "Synthetic"
category = "free"
license_model = "test"
[acquisition]
method = "local-import"
[compatibility]
formats = ["ndb"]
[policy]
authorization_required = false
redistribution = false
allow_local_compilation = true
[retention]
expiry_policy = "provider-defined"
"#;
const ADMIN: &str = "[feed]\nenabled = true\n";

fn notices(err: &str) -> usize {
    err.matches("% free in").count()
}

/// A full disk can be a sign of an attack: a small part that is free is no reason not to look.
#[test]
fn a_scan_and_a_compile_that_fit_run_at_any_percentage_and_warn_once() {
    let r = Root::new("low");
    for (percent, warns) in [(50, 0), (10, 0), (9, 1), (4, 1), (1, 1)] {
        let space = (LARGE / 100 * percent, LARGE);
        let (code, err) = r.run(space, &["signatures", "compile"]);
        assert_eq!((code, notices(&err)), (0, warns), "{percent}: {err}");
        let (code, err) = r.scan(space);
        assert_eq!((code, notices(&err)), (0, warns), "{percent}: {err}");
    }
    let (_, err) = r.scan((LARGE / 20, LARGE));
    assert!(err.contains("notice: less than 10 % free in ") && err.contains(": 102400 MiB of 2048000 MiB"), "{err}");
    // Little space in numbers is enough too.
    assert_eq!(r.scan((3 * MIB, LARGE)).0, 0);
}

#[test]
fn a_scan_whose_record_does_not_fit_is_deferred_and_leaves_nothing() {
    let r = Root::new("full");
    assert_eq!(r.run((LARGE, LARGE), &["signatures", "compile"]).0, 0);
    let (code, err) = r.scan((MIB / 2, LARGE));
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("scan DEFERRED (disk): not enough free space in ") && err.contains("Nothing was scanned"), "{err}");
    assert_eq!(r.entries("var/lib/imvscan/reports"), 0);
    assert!(!r.p("var/lib/imvscan/db/state.sqlite").exists());

    // Without a record there is nothing to write: the way out that the message names.
    r.w("etc/imvscan/imvscan.toml", "[state]\nenabled = false\n");
    assert_eq!(r.scan((0, LARGE)).0, 0);
    fs::remove_file(r.p("etc/imvscan/imvscan.toml")).unwrap();
    let (code, err) = r.scan((LARGE, LARGE));
    assert_eq!((code, r.entries("var/lib/imvscan/reports")), (0, 1), "{err}");

    // The need follows the size of the last report.
    fs::write(r.p("var/lib/imvscan/reports/SCAN-1-1.json"), vec![b' '; 5 << 20]).unwrap();
    assert_eq!(r.scan((9 * MIB, LARGE)).0, 2);
    assert_eq!(r.scan((13 * MIB, LARGE)).0, 0);
}

/// A new baseline can wait, a scan and a comparison cannot.
#[test]
fn a_new_baseline_waits_below_its_level_and_a_comparison_does_not() {
    let r = Root::new("baseline");
    assert_eq!(r.run((LARGE, LARGE), &["signatures", "compile"]).0, 0);
    let tree = r.p("tree");
    let create = |space| r.run(space, &["baseline", "create", "site", tree.to_str().unwrap()]);
    let low = (LARGE / 100 * 4, LARGE);
    let (code, err) = create(low);
    assert!(code == 2 && err.contains("baseline DEFERRED (disk): less than 5 % free in "), "{code} {err}");
    assert_eq!((r.entries("var/lib/imvscan/baselines"), r.entries("var/lib/imvscan/reports")), (0, 0));
    let (code, err) = create((LARGE / 100 * 6, LARGE));
    assert_eq!(code, 0, "{err}");
    let (code, err) = r.run(low, &["scan", "--baseline", "site"]);
    assert_eq!(code, 0, "{err}");
}

#[test]
fn a_compile_that_does_not_fit_is_refused_and_the_active_rules_stay() {
    let r = Root::new("compile");
    assert_eq!(r.run((LARGE, LARGE), &["signatures", "compile"]).0, 0);
    // The new rules decide, not the small active ones.
    r.w("etc/imvscan/rules.d/large.txt", "not a rule file");
    r.w("etc/imvscan/rules.d/large.ndb", &"Test.Large:0:*:4d41524b45522d4c41524745\n".repeat(50_000));
    let (code, err) = r.run((3 * MIB, 100 * MIB), &["signatures", "compile"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("not enough free space in ") && err.contains("The active rules stay as they are"), "{err}");
    assert_eq!((r.entries("var/lib/imvscan/signatures/generations"), r.entries("var/lib/imvscan/signatures/staging")), (1, 0));
    assert_eq!(r.scan((3 * MIB, 100 * MIB)).0, 0);
    assert_eq!(r.run((6 * MIB, 100 * MIB), &["signatures", "compile"]).0, 0);
}

#[test]
fn an_import_waits_below_its_level_and_the_levels_can_be_set() {
    let r = Root::new("import");
    let handoff = "var/lib/imvscan/feeds/synth/handoff";
    let (code, err) = r.import((LARGE / 100 * 4, LARGE));
    assert_eq!((code, r.entries(handoff)), (2, 0), "{err}");
    assert!(err.contains("import DEFERRED (disk): less than 5 % free in "), "{err}");
    let (code, err) = r.import((10, 100));
    assert_eq!((code, r.entries(handoff)), (3, 0), "{err}");
    assert!(err.contains("not enough free space in "), "{err}");

    let (code, err) = r.import((LARGE / 100 * 7, LARGE));
    assert_eq!((code, notices(&err), r.entries(handoff)), (0, 1, 1), "{err}");

    r.w("etc/imvscan/imvscan.toml", "[limits]\ndisk_warn_percent = 0\ndisk_defer_percent = 0\n");
    r.w("in/a.ndb", "Synth.Other:0:*:4d41524b45522d53594e5448\n");
    let (code, err) = r.import((LARGE / 100, LARGE));
    assert_eq!((code, notices(&err), r.entries(handoff)), (0, 0, 2), "{err}");
    r.w("etc/imvscan/imvscan.toml", "[limits]\ndisk_defer_percent = 30\n");
    assert_eq!(r.import((LARGE / 100 * 29, LARGE)).0, 2);
    r.w("etc/imvscan/imvscan.toml", "[limits]\ndisk_warn_percent = 91\n");
    let (code, err) = r.scan((LARGE, LARGE));
    assert!(code == 3 && err.contains("limits.disk_warn_percent"), "{code} {err}");
}
