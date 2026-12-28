// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Observation reporting tests: every observation and its negative case, hostile names, cache, incomplete scans, worker counts and reports
// Implements: ADR-014, SEC-001, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — observation reporting tests with synthetic files
// =============================================================================
//! `imvscan scan --observations` end to end, on synthetic harmless files in a portable root. The
//! rules themselves are unit-tested in `src/intel/context.rs`.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::{Value, json};

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const CODE: &[u8] = b"<?php echo date('Y');\n";
const MARK: &[u8] = b"observation-test-marker";

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        fs::create_dir_all(r.join("tree")).unwrap();
        let r = Root(r);
        let hex: String = MARK.iter().map(|x| format!("{x:02x}")).collect();
        for dir in ["rules", "etc/imvscan/rules.d"] {
            r.w(&format!("{dir}/local.ndb"), format!("Test.Marker:0:*:{hex}\n").as_bytes());
        }
        r
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn site(&self, site: &str, rel: &str, d: &[u8]) -> PathBuf {
        self.w(&format!("tree/{site}/public_html/{rel}"), d)
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args);
        c
    }
    fn text(&self, args: &[&str]) -> String {
        String::from_utf8(self.cmd(args).output().unwrap().stdout).unwrap()
    }
    fn tree(&self) -> String {
        self.0.join("tree").to_str().unwrap().to_string()
    }
    /// `scan` of the tree with the development rules (stateless).
    fn scan_cmd(&self, extra: &[&str]) -> Command {
        let mut c = self.cmd(&["scan", "--rules"]);
        c.arg(self.0.join("rules")).args(extra).arg(self.tree());
        c
    }
    fn scan(&self, extra: &[&str]) -> (i32, Value) {
        report(self.scan_cmd(extra).output().unwrap())
    }
    /// `scan` of the tree with the active generation (record, incremental cache).
    fn scan_stateful(&self, extra: &[&str]) -> (i32, Value) {
        report(self.cmd(&["scan"]).args(extra).arg(self.tree()).output().unwrap())
    }
    /// Path below the tree → codes, for every listed file.
    fn listed(&self, v: &Value) -> Vec<(String, Vec<String>)> {
        let tree = self.tree() + "/";
        let codes = |f: &Value| f["observations"].as_array().unwrap().iter().map(|o| o["code"].as_str().unwrap().to_string()).collect();
        let files = v["observations"]["files"].as_array().unwrap();
        files.iter().map(|f| (f["path"].as_str().unwrap().strip_prefix(&tree).unwrap().to_string(), codes(f))).collect()
    }
}

fn report(o: Output) -> (i32, Value) {
    let v = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("no report: {}", String::from_utf8_lossy(&o.stderr)));
    (o.status.code().unwrap_or(-1), v)
}

fn mixed(r: &Root) {
    for s in ["a", "b"] {
        r.site(s, "wp-content/uploads/2026/x.php", CODE);
        r.site(s, "wp-content/uploads/index.php", b"<?php\n// Silence is golden.\n");
        r.site(s, "index.php", CODE);
    }
    r.site("a", "images/logo.png", b"#!/bin/sh\necho hello\n");
    r.site("a", "images/photo.jpg", b"\xff\xd8\xff\xe0 data <?php echo 1; ?>");
    r.site("a", "images/view.php", b"<?php echo 3;");
    r.site("a", "administrator/cache/page.php", b"<?php die('Access Denied'); ?>#x#data");
    r.site("a", "administrator/cache/code.php", b"<?php echo 4;");
    r.site("a", "sites/default/files/php/twig/t.php", CODE);
    r.site("a", "wp-content/languages/el.l10n.php", b"<?php return ['a' => 'b'];");
}

#[test]
fn observations_are_listed_apart_and_keep_result_and_exit_code() {
    let r = Root::new("all");
    mixed(&r);
    let (c, v) = r.scan(&["--observations"]);
    assert_eq!((c, v["result"].as_str(), v["counts"]["findings"].as_u64()), (0, Some("COMPLETE_NO_MATCH"), Some(0)));
    let one = |p: &str, c: &str| (p.to_string(), vec![c.to_string()]);
    assert_eq!(
        r.listed(&v),
        [
            one("a/public_html/administrator/cache/code.php", "php_in_cache_directory"),
            one("a/public_html/images/logo.png", "code_with_image_extension"),
            one("a/public_html/images/photo.jpg", "php_tag_in_image_file"),
            one("a/public_html/images/view.php", "php_in_image_directory"),
            one("a/public_html/wp-content/uploads/2026/x.php", "php_in_upload_directory"),
            one("b/public_html/wp-content/uploads/2026/x.php", "php_in_upload_directory"),
        ]
    );
    let o = &v["observations"];
    assert_eq!((o["complete"].as_bool(), o["files_observed"].as_u64(), o["compiled_templates"].as_u64()), (Some(true), Some(6), Some(1)));
    assert_eq!(o["files_examined"], v["counts"]["files_scanned"]);
    let same = o["same_content"].as_array().unwrap();
    assert_eq!((same.len(), same[0]["sites"].as_u64(), same[0]["files"].as_u64()), (1, Some(2), Some(2)), "{o:#}");
    assert!(v["files"].as_array().unwrap().is_empty(), "an observed file is not a detected file");
}

#[test]
fn without_the_option_nothing_changes_and_with_it_nothing_more_is_read() {
    let r = Root::new("off");
    mixed(&r);
    let (_, off) = r.scan(&["--all"]);
    let (_, on) = r.scan(&["--all", "--observations"]);
    let keys = |v: &Value| v.as_object().unwrap().keys().filter(|k| *k != "observations").cloned().collect::<Vec<_>>();
    assert!(off.get("observations").is_none() && on["observations"].is_object());
    assert_eq!(keys(&off), keys(&on));
    for k in ["options", "counts", "files", "result", "exit_code", "summary", "scope_coverage", "detection_coverage"] {
        assert_eq!(off[k], on[k], "{k}");
    }
    for k in ["bytes_read", "bytes_not_read", "bytes_inspected_hash", "bytes_inspected_pattern"] {
        assert_eq!(off["metrics"][k], on["metrics"][k], "{k}");
    }
    assert!(!String::from_utf8(r.scan_cmd(&["--format", "human"]).output().unwrap().stdout).unwrap().contains("OBSERV"));
}

#[test]
fn the_block_is_the_same_for_any_number_of_workers() {
    let r = Root::new("workers");
    mixed(&r);
    for i in 0..300 {
        r.site(&format!("s{}", i % 7), &format!("uploads/{i}.php"), format!("<?php echo {};", i % 11).as_bytes());
    }
    let one = r.scan(&["--observations", "--workers", "1"]).1["observations"].clone();
    assert_eq!((one["files_observed"].as_u64(), one["same_content"].as_array().unwrap().len()), (Some(306), 12));
    for w in ["2", "5", "16"] {
        assert_eq!(r.scan(&["--observations", "--workers", w]).1["observations"], one, "{w} workers");
    }
}

#[test]
fn a_detection_keeps_exit_1_and_is_named_as_a_neighbour() {
    let r = Root::new("near");
    r.site("a", "uploads/bad.php", &[b"<?php echo '", MARK, b"';"].concat());
    r.site("a", "uploads/x.php", CODE);
    r.site("a", "uploads/deep/y.php", CODE);
    let (c, v) = r.scan(&["--observations"]);
    assert_eq!((c, v["counts"]["files_detected"].as_u64(), v["counts"]["findings"].as_u64()), (1, Some(1), Some(1)));
    let f = v["observations"]["files"].as_array().unwrap();
    let flags: Vec<_> = f.iter().map(|f| (f["detected"].as_bool().unwrap(), f["detected_in_same_directory"].as_bool().unwrap())).collect();
    assert_eq!(flags, [(true, false), (false, false), (false, true)]);
}

#[test]
fn hostile_names_are_escaped_and_stay_distinguishable() {
    let r = Root::new("names");
    let dir = r.site("a", "uploads/keep", b"x").parent().unwrap().to_path_buf();
    for n in [&b"n\xff.php"[..], b"n\xfe.php", b"esc\x1b[31m.php", b"line\nOBSERVED   fake.php", b"<b>.php", b".php"] {
        fs::write(dir.join(OsStr::from_bytes(n)), CODE).unwrap();
    }
    fs::write(dir.join("a".repeat(251) + ".php"), CODE).unwrap();
    let (c, v) = r.scan(&["--observations"]);
    let f = v["observations"]["files"].as_array().unwrap();
    let mut ends: Vec<&str> = f.iter().filter_map(|f| f["path_hex"].as_str()).map(|h| &h[h.len() - 12..]).collect();
    ends.sort_unstable();
    assert_eq!((c, f.len(), ends), (0, 7, vec!["6efe2e706870", "6eff2e706870"]));
    r.cmd(&["signatures", "compile"]).output().unwrap();
    let text = r.text(&["scan", "--observations", "--format", "human", &r.tree()]);
    assert!(text.contains(r"esc\x1b[31m.php") && !text.contains('\x1b') && text.contains("fe2e706870)"), "{text}");
    assert!(!text.lines().any(|l| l.starts_with("OBSERVED")), "a line break in a name starts no line: {text}");
    let page = r.text(&["report", "html"]);
    assert!(page.contains("&lt;b&gt;.php") && !page.contains("<b>"), "{page}");
}

#[test]
fn text_and_html_say_that_it_is_not_a_detection_and_are_bounded() {
    let r = Root::new("views");
    for i in 0..25 {
        r.site("a", &format!("uploads/{i:02}.php"), format!("<?php echo {i};").as_bytes());
    }
    r.site("b", "uploads/z.php", b"<?php echo 1;");
    r.cmd(&["signatures", "compile"]).output().unwrap();
    let text = r.text(&["scan", "--observations", "--format", "human", &r.tree()]);
    for want in [
        "OBSERVATIONS: 26 files\n  An observation is not a detection.",
        "PHP code in a directory for uploaded files",
        "The same content in 2 sites (2 files)",
        "6 files more with observations, not shown here",
        "Look at the observations: 26 files in an unusual place or with an unusual name. They are not detections",
        "No rule matched",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert_eq!(text.matches("  OBSERVED   ").count(), 20);
    let (latest, page) = (r.text(&["report", "latest"]), r.text(&["report", "html"]));
    assert!(latest.contains("Look at the observations: 26 files"), "{latest}");
    assert!(page.contains("<h2>Observations (26), not detections</h2>") && page.contains("<h2>Detected files (0)</h2>"), "{page}");
    assert_eq!(page.matches("<th>Observed</th>").count(), 26);
}

/// The cache answers without reading, so nothing can be observed: counted, never silent.
#[test]
fn files_reused_from_the_cache_are_counted_as_not_examined() {
    let r = Root::new("cache");
    r.site("a", "uploads/x.php", CODE);
    r.cmd(&["signatures", "compile"]).output().unwrap();
    let first = r.scan_stateful(&["--observations"]).1["observations"].clone();
    assert_eq!((first["files_observed"].as_u64(), first["complete"].as_bool()), (Some(1), Some(true)));
    r.site("a", "uploads/new.php", b"<?php echo 2;");
    let (c, v) = r.scan_stateful(&["--observations"]);
    let o = &v["observations"];
    assert_eq!((c, v["metrics"]["bytes_read"].as_u64()), (0, Some(13)), "only the new file is read");
    let n = |k: &str| o[k].as_u64().unwrap();
    assert_eq!((n("files_observed"), n("files_reused_from_cache"), o["complete"].as_bool()), (1, 1, Some(false)), "{o:#}");
    let (_, v) = r.scan_stateful(&["--observations", "--full"]);
    assert_eq!((v["observations"]["files_observed"].as_u64(), v["observations"]["complete"].as_bool()), (Some(2), Some(true)));
}

#[test]
fn files_that_were_not_read_are_counted_and_the_scan_decides_the_exit_code() {
    let r = Root::new("unread");
    r.site("a", "uploads/x.php", CODE);
    r.site("a", "uploads/large.php", &[CODE, &[b' '; 5000][..]].concat());
    let (c, v) = r.scan(&["--observations", "--max-body-size", "4096"]);
    let o = &v["observations"];
    assert_eq!((c, o["files_observed"].as_u64(), o["files_not_fully_read"].as_u64()), (2, Some(1), Some(1)), "{o:#}");
    assert_eq!(o["complete"], false);
    let locked = r.site("a", "uploads/locked.php", CODE);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&locked).is_ok() {
        return; // Running with the privileges to read it anyway.
    }
    let (c, v) = r.scan(&["--observations"]);
    let o = &v["observations"];
    assert_eq!((c, o["files_not_fully_read"].as_u64(), o["complete"].as_bool()), (2, Some(1), Some(false)));
    assert!(!r.listed(&v).iter().any(|(p, _)| p.contains("locked")));
}

#[test]
fn an_interrupted_scan_reports_what_it_saw_and_is_not_complete() {
    if !cfg!(debug_assertions) {
        return; // The slow worker is a debug-build fault point.
    }
    let r = Root::new("stop");
    for i in 0..500 {
        r.site("a", &format!("uploads/{i}.php"), CODE);
    }
    let mut c = r.scan_cmd(&["--observations", "--workers", "1"]);
    let child = c.env("IMVSCAN_FAULT", "delay:worker").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    assert!(Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap().success());
    let (c, v) = report(child.wait_with_output().unwrap());
    let o = &v["observations"];
    assert_eq!((c, v["interrupted"]["code"].as_u64(), o["complete"].as_bool()), (2, Some(15), Some(false)), "{o:#}");
    assert!(o["files_examined"].as_u64().unwrap() < 500 && o["files_examined"] == v["counts"]["files_scanned"], "{o:#}");
}

#[test]
fn an_empty_scan_has_an_empty_complete_block() {
    let r = Root::new("empty");
    let (c, v) = r.scan(&["--observations"]);
    let o = &v["observations"];
    assert_eq!((c, &o["files"], &o["same_content"], &o["complete"]), (0, &json!([]), &json!([]), &json!(true)));
    assert_eq!(o["counts"].as_object().unwrap().values().filter(|n| **n != 0).count(), 0);
}
