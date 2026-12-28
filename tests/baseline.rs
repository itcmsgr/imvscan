// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Local integrity baselines end to end: changes, gaps, seal, exit codes, equal detection with and without a baseline, bounded memory
// Implements: ADR-079, ADR-021, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests with synthetic files
// =============================================================================
//! `imvscan baseline` and `imvscan scan --baseline` with the real program. Synthetic harmless files in a
//! portable root.

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const MARK: &str = "baseline-marker-7d1e";

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = Root(PrivateDir::new(tag));
        let hex: String = MARK.bytes().map(|x| format!("{x:02x}")).collect();
        r.w("etc/imvscan/rules.d/local.ndb", format!("Test.Marker:0:*:{hex}\n").as_bytes());
        assert_eq!(r.run(&["signatures", "compile"], "").0, 0);
        r
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn site(&self) -> String {
        self.0.join("site").to_str().unwrap().into()
    }
    fn command(&self, args: &[&str], fault: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1").env("IMVSCAN_FAULT", fault).arg("--root").arg(&*self.0).args(args);
        if fault.is_empty() {
            c.env_remove("IMVSCAN_FAULT");
        }
        c
    }
    fn run(&self, args: &[&str], fault: &str) -> (i32, String, String) {
        let o = self.command(args, fault).output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (o.status.code().unwrap_or(-1), text(&o.stdout), text(&o.stderr))
    }
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let (code, out, err) = self.run(args, "");
        (code, serde_json::from_str(&out).unwrap_or_else(|_| panic!("{args:?}: no JSON: {err}")))
    }
    fn create(&self, name: &str) -> (i32, Value) {
        self.json(&["baseline", "create", name, &self.site()])
    }
    fn check(&self, args: &[&str]) -> (i32, Value) {
        self.json(&[&["scan", "--baseline", "s"], args].concat())
    }
    fn baselines(&self) -> Vec<PathBuf> {
        let Ok(d) = fs::read_dir(self.0.join("var/lib/imvscan/baselines")) else { return Vec::new() };
        let mut v: Vec<PathBuf> = d.map(|e| e.unwrap().path()).filter(|p| !p.ends_with(".lock")).collect();
        v.sort();
        v
    }
    /// A small site; it has everything that the changes below need.
    fn small(&self) {
        for f in ["index.php", "edit.php", "gone.php", "old name.php", "mode.php", "d/in.php", "gone dir/x.php"] {
            self.w(&format!("site/{f}"), format!("<?php echo '{f}';").as_bytes());
        }
        // Whatever the umask is.
        fs::set_permissions(self.0.join("site/mode.php"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(self.0.join("site/d"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("index.php", self.0.join("site/link")).unwrap();
        // The marker is known when the baseline is made.
        self.w("site/known.txt", MARK.as_bytes());
    }
}

/// VERIFIED, MODIFIED, UNEXPECTED, MISSING, UNVERIFIABLE.
fn numbers(v: &Value) -> [u64; 5] {
    ["verified", "modified", "unexpected", "missing", "unverifiable"].map(|k| v["baseline_integrity"][k].as_u64().unwrap())
}

/// The last part of the paths in a list.
fn names(v: &Value, list: &str) -> Vec<String> {
    let l = v["baseline_integrity"][list].as_array().unwrap();
    l.iter().map(|x| x["path"].as_str().unwrap().rsplit('/').next().unwrap().to_string()).collect()
}

fn statement(v: &Value) -> String {
    let s = v["overview"]["statements"].as_array().unwrap().iter().find(|s| s["code"] == "baseline_integrity");
    s.map(|s| s["state"].as_str().unwrap().to_string()).unwrap_or_default()
}

#[test]
fn every_kind_of_change_is_reported_and_detection_stays_a_separate_statement() {
    let r = Root::new("bl-changes");
    r.small();
    let (code, v) = r.create("s");
    assert_eq!((code, v["result"].as_str(), statement(&v).as_str()), (1, Some("DETECTED"), "created"));
    let b = &v["baseline_integrity"];
    assert_eq!(
        (b["action"].as_str(), b["files"].as_u64(), b["directories"].as_u64(), b["links"].as_u64()),
        (Some("created"), Some(8), Some(3), Some(1))
    );
    assert_eq!(b["detected_when_created_total"], 1);

    // Nothing changed: all of it is VERIFIED, and the known file is still detected.
    let (code, v) = r.check(&["--fail-on-change"]);
    assert_eq!((code, numbers(&v), statement(&v).as_str()), (1, [12, 0, 0, 0, 0], "verified"));
    assert_eq!(names(&v, "verified_to_review"), ["known.txt"]);
    assert_eq!(names(&v, "detected_when_created"), ["known.txt"]);

    let site = r.0.join("site");
    r.w("site/edit.php", b"<?php echo 'EDIT.php';");
    fs::remove_file(site.join("gone.php")).unwrap();
    fs::remove_dir_all(site.join("gone dir")).unwrap();
    fs::rename(site.join("old name.php"), site.join("new name.php")).unwrap();
    fs::set_permissions(site.join("mode.php"), fs::Permissions::from_mode(0o666)).unwrap();
    fs::set_permissions(site.join("d"), fs::Permissions::from_mode(0o777)).unwrap();
    fs::remove_file(site.join("link")).unwrap();
    symlink("known.txt", site.join("link")).unwrap();
    r.w("site/zz.txt", MARK.as_bytes());
    let (code, v) = r.check(&["--fail-on-change"]);
    assert_eq!((code, v["result"].as_str(), statement(&v).as_str()), (1, Some("DETECTED"), "modified"), "a detection has precedence");
    // The root directory, index.php, d/in.php and known.txt.
    assert_eq!(numbers(&v), [4, 4, 2, 4, 0]);
    assert_eq!(names(&v, "modified_listed"), ["d", "edit.php", "link", "mode.php"]);
    assert_eq!(names(&v, "unexpected_listed"), ["zz.txt", "new name.php"], "the detected file first");
    assert_eq!(names(&v, "missing_listed"), ["gone dir", "x.php", "gone.php", "old name.php"]);
    let b = &v["baseline_integrity"];
    let changed: Vec<&str> = b["modified_listed"].as_array().unwrap().iter().map(|m| m["changed"][0].as_str().unwrap()).collect();
    assert_eq!(changed, ["mode", "content", "target", "mode"]);
    assert!(b["unexpected_listed"][1]["same_content_as"]["path"].as_str().unwrap().ends_with("/old name.php"));
    assert_eq!(
        (b["unexpected_listed"][0]["integrity"].as_str(), b["unexpected_listed"][0]["detection"].as_str()),
        (Some("UNEXPECTED"), Some("DETECTED"))
    );
    assert_eq!((&b["modified_listed"][3]["before"]["mode"], &b["modified_listed"][3]["now"]["mode"]), (&"0644".into(), &"0666".into()));

    let (_, text, _) = r.run(&["scan", "--baseline", "s", "--format", "human"], "");
    for part in
        ["BASELINE INTEGRITY: s", "4 MODIFIED", "mode 0644 -> 0666", "target index.php -> known.txt", "can contain malware from before"]
    {
        assert!(text.contains(part), "{part}: {text}");
    }
    let page = r.run(&["report", "html"], "").1;
    assert!(page.contains("Baseline integrity, not detections"), "{page}");
}

/// The rest of the report is the same with and without a baseline.
#[test]
fn a_baseline_changes_nothing_in_the_scan_itself() {
    let r = Root::new("bl-same");
    r.small();
    r.w("site/runs.php", b"<?php eval($_POST['x']);");
    r.w("site/large.txt", &[b'x'; 9000]);
    r.create("s");
    let options = ["--all", "--no-cache", "--format", "json", "--max-body-size", "4096"];
    let (c0, plain) = r.json(&[&["scan"], &options[..], &[&r.site()]].concat());
    let (c1, with) = r.check(&options);
    assert_eq!(c0, c1);
    // Also a file over the size limit is compared; its coverage stays what it was.
    assert_eq!(numbers(&with)[4], 0);
    for k in ["files", "counts", "result", "exit_code", "scope_coverage", "detection_coverage", "php_analysis"] {
        assert_eq!(plain[k], with[k], "{k}");
    }
    assert!(plain.get("baseline_integrity").is_none() && statement(&plain).is_empty());
    assert_eq!(plain["overview"]["statements"].as_array().unwrap().len(), 5);
}

#[test]
fn differences_change_the_exit_code_only_when_asked_and_gaps_make_the_result_incomplete() {
    let r = Root::new("bl-exit");
    r.w("site/a.txt", b"one");
    r.w("site/d/b.txt", b"two");
    assert_eq!(r.create("s").0, 0);
    assert_eq!(r.check(&["--fail-on-change"]).0, 0);
    r.w("site/a.txt", b"other");
    assert_eq!(r.check(&[]).0, 0);
    let (code, v) = r.check(&["--fail-on-change"]);
    assert_eq!((code, v["exit_code"].as_i64(), v["result"].as_str()), (5, Some(5), Some("COMPLETE_NO_MATCH")));

    // A directory that cannot be listed: nothing in it is missing.
    let d = r.0.join("site/d");
    fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
    let closed = fs::read_dir(&d).is_err();
    let (code, v) = r.check(&["--fail-on-change"]);
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    // Root can list it all the same.
    if closed {
        assert_eq!((code, v["result"].as_str(), v["baseline_integrity"]["complete"].as_bool()), (2, Some("INCOMPLETE"), Some(false)));
        assert_eq!((numbers(&v)[3], names(&v, "missing_listed").len()), (0, 0));
        assert!(names(&v, "unverifiable_listed").contains(&"b.txt".to_string()));
    }

    // Stopped by an error while the baseline is read: the scan is complete, the comparison is not.
    let (code, out, _) = r.run(&["scan", "--baseline", "s", "--format", "json"], "error:baseline_read");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, numbers(&v)[3], statement(&v).as_str()), (2, 0, "incomplete"));
    assert_eq!(v["counts"]["files_scanned"], 2);
}

#[test]
fn a_baseline_is_never_replaced_and_a_damaged_one_is_not_used() {
    let r = Root::new("bl-seal");
    r.w("site/a.txt", b"one");
    assert_eq!(r.create("s").0, 0);
    let before = r.baselines();
    assert_eq!(fs::metadata(&before[0]).unwrap().permissions().mode() & 0o777, 0o600);
    let (code, _, err) = r.run(&["baseline", "create", "s", &r.site()], "");
    assert_eq!(code, 3, "{err}");
    assert_eq!(r.baselines(), before);
    assert_eq!(r.json(&["baseline", "show", "s"]).1["seal"], r.json(&["baseline", "list"]).1["baselines"][0]["seal"]);

    // One byte differs: refused before the scan starts, but it can be deleted.
    let mut bytes = fs::read(&before[0]).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::set_permissions(&before[0], fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&before[0], bytes).unwrap();
    let scans = || r.json(&["report", "list", "--json"]).1.to_string();
    let had = scans();
    assert_eq!(r.run(&["scan", "--baseline", "s"], "").0, 3);
    assert_eq!(r.run(&["baseline", "show", "s"], "").0, 3);
    assert_eq!(scans(), had, "no scan was started");
    assert_eq!(r.json(&["baseline", "delete", "s"]).1["deleted"], "s");
    assert!(r.baselines().is_empty());
    for args in [
        &["scan", "--baseline", "s"][..],
        &["baseline", "delete", "s"],
        &["baseline", "show", "../s"],
        &["baseline", "create", "../s", &r.site()],
    ] {
        assert_eq!(r.run(args, "").0, 3, "{args:?}");
    }
    assert!(r.0.join("site/a.txt").exists());
}

#[test]
fn an_unfinished_creation_leaves_no_baseline() {
    let r = Root::new("bl-kill");
    r.w("site/a.txt", b"one");
    for fault in ["kill:baseline_write", "kill:baseline_finish"] {
        assert_eq!(r.run(&["baseline", "create", "s", &r.site()], fault).0, -1);
        assert_eq!(r.json(&["baseline", "list"]).1["baselines"].as_array().unwrap().len(), 0, "{fault}");
    }
    // Not written: an operational failure, never "made".
    let (code, out, _) = r.run(&["baseline", "create", "s", &r.site(), "--format", "json"], "error:baseline_write");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, v["baseline_integrity"]["action"].as_str(), statement(&v).as_str()), (4, Some("not_created"), "not_created"));
    // The name is free, and what the killed ones left is removed.
    assert_eq!(r.create("s").0, 0);
    assert_eq!(r.baselines().len(), 1);
}

#[test]
fn only_one_of_two_creations_with_the_same_name_succeeds() {
    let r = Root::new("bl-two");
    r.w("site/a.txt", b"one");
    // The test needs scans side by side; the default is one at a time.
    r.w("etc/imvscan/imvscan.toml", b"[limits]\ncoordination = \"none\"\n");
    let start = || r.command(&["baseline", "create", "s", &r.site()], "").stdout(std::process::Stdio::null()).spawn().unwrap();
    let mut both = [start(), start()];
    let mut codes = both.each_mut().map(|c| c.wait().unwrap().code().unwrap());
    codes.sort_unstable();
    assert_eq!((codes, r.baselines().len()), ([0, 3], 1));
}

#[test]
fn a_directory_that_moved_or_holds_the_program_itself_is_refused() {
    let r = Root::new("bl-dir");
    let file = r.w("site/a.txt", b"one");
    assert_eq!(r.run(&["baseline", "create", "s", file.to_str().unwrap()], "").0, 3);
    assert_eq!(r.run(&["baseline", "create", "s", r.0.to_str().unwrap()], "").0, 3);
    assert_eq!(r.create("s").0, 0);
    // The site is now a link to another directory.
    fs::rename(r.0.join("site"), r.0.join("other")).unwrap();
    assert_eq!(r.run(&["scan", "--baseline", "s"], "").0, 3, "it does not exist");
    symlink("other", r.0.join("site")).unwrap();
    let (code, _, err) = r.run(&["scan", "--baseline", "s"], "");
    assert!(code == 3 && err.contains("now leads to"), "{err}");
}

/// Names from outside cannot write lines or codes into the report, and are compared byte for byte.
#[test]
fn a_name_with_control_characters_or_other_bytes_is_escaped() {
    let r = Root::new("bl-names");
    r.w("site/a.txt", b"one");
    r.create("s");
    r.w("site/x\n    VERIFIED     y\x1b[2J.txt", b"two");
    fs::write(r.0.join("site").join(std::ffi::OsStr::from_bytes(b"n\xff.txt")), "three").unwrap();
    let (_, v) = r.check(&[]);
    assert_eq!(numbers(&v), [2, 0, 2, 0, 0]);
    assert!(v["baseline_integrity"]["unexpected_listed"].as_array().unwrap().iter().any(|l| l["path_hex"].is_string()));
    let (_, text, _) = r.run(&["scan", "--baseline", "s", "--format", "human"], "");
    assert!(!text.contains('\x1b') && !text.contains("\n    VERIFIED     y"), "{text}");
}

/// A stopped scan says nothing about what it did not reach.
#[test]
fn a_scan_that_reached_its_time_limit_reports_nothing_as_missing() {
    let r = Root::new("bl-time");
    for i in 0..300 {
        r.w(&format!("site/{i:03}.txt"), format!("text {i}").as_bytes());
    }
    r.create("s");
    let (code, out, _) =
        r.run(&["scan", "--baseline", "s", "--format", "json", "--workers", "1", "--max-duration", "1"], "delay:reader_after_opath");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(v["interrupted"].is_object());
    assert_eq!((code, numbers(&v)[3], statement(&v).as_str()), (2, 0, "incomplete"));
    assert!(v["baseline_integrity"]["not_reached"].as_u64().unwrap() > 0);
}

/// The comparison keeps four bits of each entry, not a list of all files. A permanent bound, not a measurement.
#[test]
fn memory_does_not_grow_with_the_number_of_files() {
    let r = Root::new("bl-memory");
    let round = |name: &str, n: usize| {
        for i in 0..n {
            r.w(&format!("site/{}/{i:05}.txt", i % 7), format!("text {i}").as_bytes());
        }
        let (_, made) = r.create(name);
        let (code, v) = r.json(&["scan", "--baseline", name]);
        assert_eq!((code, numbers(&v)), (0, [n as u64 + 8, 0, 0, 0, 0]));
        [made, v].map(|v| v["metrics"]["peak_rss_bytes"].as_u64().unwrap() as i64)
    };
    let (small, large) = (round("small", 3_000), round("large", 23_000));
    let per_file = [0, 1].map(|i| (large[i] - small[i]) / 20_000);
    assert!(per_file[0] < 200 && per_file[1] < 200, "{per_file:?} bytes per file");
}
