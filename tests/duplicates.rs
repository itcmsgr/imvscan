// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Exact duplicate reporting tests: staged comparison, hardlinks, sparse and unreadable files, cancellation, exit codes, cache rescans and read cost
// Implements: SEC-001, SEC-006
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — duplicate reporting test implementation with synthetic fixtures
// =============================================================================
//! `imvscan scan --duplicates` end to end, on synthetic files in a portable root. The decision
//! rules themselves are unit-tested in `src/intel/duplicates.rs`.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const EDGE: usize = 64 * 1024;

/// The EICAR anti-malware test string, assembled at run time.
/// One byte stands before it, so the file is not the official test file (tests/eicar_test_file.rs) and
/// a rule that matches it is an ordinary detection.
fn eicar() -> Vec<u8> {
    ["#", r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat().into_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Deterministic data without zero runs.
fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add((i >> 8) as u8).wrapping_add(seed) | 1).collect()
}

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        fs::create_dir_all(r.join("tree")).unwrap();
        let r = Root(r);
        let rule = format!("Test.EICAR:0:*:{}\n", hex(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"));
        r.w("rules/local.ndb", rule.as_bytes());
        r.w("etc/imvscan/rules.d/local.ndb", rule.as_bytes());
        r
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn sparse(&self, rel: &str, len: u64) {
        let f = File::create(self.p(rel)).unwrap();
        f.set_len(len).unwrap();
        f.write_all_at(b"data", 0).unwrap();
        f.sync_all().unwrap();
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
    fn compile(&self) {
        assert!(self.cmd(&["signatures", "compile"]).output().unwrap().status.success());
    }
    /// `scan` of the tree with the development rules (stateless).
    fn scan_cmd(&self, extra: &[&str]) -> Command {
        let mut c = self.cmd(&["scan", "--rules"]);
        c.arg(self.p("rules")).args(extra).arg(self.p("tree"));
        c
    }
    fn scan(&self, extra: &[&str]) -> (i32, Value) {
        report(self.scan_cmd(extra).output().unwrap())
    }
    /// `scan` of the tree with the active generation (record, incremental cache).
    fn scan_stateful(&self, extra: &[&str]) -> (i32, Value) {
        report(self.cmd(&["scan"]).args(extra).arg(self.p("tree")).output().unwrap())
    }
    fn human(&self, extra: &[&str]) -> String {
        let mut a = vec!["--format", "human", "--duplicates"];
        a.extend_from_slice(extra);
        String::from_utf8(self.scan_cmd(&a).output().unwrap().stdout).unwrap()
    }
    /// Paths below the tree of every copy of group `i`.
    fn group(&self, d: &Value, i: usize) -> Vec<Vec<String>> {
        let tree = self.p("tree").to_str().unwrap().to_string() + "/";
        let rel = |p: &Value| p["path"].as_str().unwrap().strip_prefix(&tree).unwrap().to_string();
        d["groups"][i]["copies"].as_array().unwrap().iter().map(|c| c["paths"].as_array().unwrap().iter().map(rel).collect()).collect()
    }
}

fn report(o: std::process::Output) -> (i32, Value) {
    let v = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("no report: {}", String::from_utf8_lossy(&o.stderr)));
    (o.status.code().unwrap_or(-1), v)
}

fn len(v: &Value) -> usize {
    v.as_array().unwrap().len()
}

fn causes(d: &Value) -> Vec<&str> {
    d["unresolved"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["members"].as_array().unwrap())
        .map(|m| m["cause"].as_str().unwrap())
        .collect()
}

/// Wait for the end of a child that must not hang.
fn wait(mut c: Child) -> std::process::Output {
    let t0 = Instant::now();
    while c.try_wait().unwrap().is_none() {
        if t0.elapsed() > Duration::from_secs(60) {
            let _ = c.kill();
            panic!("the scan hangs");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    c.wait_with_output().unwrap()
}

/// True when the test filesystem never shares extents, so that savings are stated.
fn savings_stated(d: &Value) -> bool {
    d["groups"].as_array().unwrap().iter().flat_map(|g| g["copies"].as_array().unwrap()).all(|c| c["may_share_extents"] == false)
}

#[test]
fn identical_files_are_one_group_and_keep_exit_0() {
    let r = Root::new("same");
    r.w("tree/a.bin", &data(5000, 1));
    r.w("tree/sub/b.bin", &data(5000, 1));
    r.w("tree/head.bin", &data(5000, 2));
    r.w("tree/alone.bin", &data(6000, 1));
    r.w("tree/empty1", b"");
    r.w("tree/empty2", b"");
    symlink(r.p("tree/a.bin"), r.p("tree/link")).unwrap();
    let (c, v) = r.scan(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!((c, v["result"].as_str(), d["complete"].as_bool()), (0, Some("COMPLETE_NO_MATCH"), Some(true)), "{d:#}");
    assert_eq!(d["size_groups"], json!({ "examined": 1, "confirmed": 1, "distinct": 0, "unresolved": 0 }));
    assert_eq!(r.group(d, 0), [["a.bin"], ["sub/b.bin"]], "the symlink is not a copy");
    assert_eq!((d["files_empty"].as_u64(), len(&d["groups"]), len(&d["hardlinks"])), (Some(2), 1, 0));
    // Everything was read by the malware scan already.
    assert_eq!((d["reads"]["partial_bytes"].as_u64(), d["reads"]["full_bytes"].as_u64()), (Some(0), Some(0)));
    if savings_stated(d) {
        let blocks = fs::metadata(r.p("tree/a.bin")).unwrap().blocks() * 512;
        assert_eq!(d["recoverable_bytes"], blocks, "allocated, not logical, bytes");
    }
}

#[test]
fn flag_off_changes_neither_report_shape_nor_reads() {
    let r = Root::new("off");
    r.w("tree/a", &data(300_000, 1));
    r.w("tree/b", &data(300_000, 1));
    let (c0, off) = r.scan(&["--all"]);
    let (c1, on) = r.scan(&["--all", "--duplicates"]);
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert!(off.get("duplicates").is_none());
    let without: Vec<String> = keys(&on).into_iter().filter(|k| k != "duplicates").collect();
    assert_eq!(keys(&off), without);
    for k in ["options", "counts", "files", "result", "exit_code", "scope_coverage", "detection_coverage"] {
        assert_eq!(off[k], on[k], "{k}");
    }
    for k in ["bytes_read", "bytes_not_read", "bytes_inspected_hash", "bytes_inspected_pattern"] {
        assert_eq!(off["metrics"][k], on["metrics"][k], "{k}");
    }
    assert_eq!((c0, c1, off["metrics"]["bytes_read"].as_u64()), (0, 0, Some(600_000)));
    let o = r.scan_cmd(&["--duplicates-min-size", "5"]).output().unwrap();
    assert_eq!(o.status.code(), Some(3), "the minimum size needs --duplicates");
}

/// Files above the body limit are not read by the scan: every byte is read for the comparison.
#[test]
fn staged_reads_tell_head_middle_and_equal_files_apart() {
    let r = Root::new("staged");
    let n = 4 * EDGE;
    let base = data(n, 1);
    let (mut head, mut middle, mut tail) = (base.clone(), base.clone(), base.clone());
    head[10] ^= 2;
    middle[n / 2] ^= 2;
    tail[n - 10] ^= 2;
    for (name, d) in [("base", &base), ("copy", &base), ("head", &head), ("middle", &middle), ("tail", &tail)] {
        r.w(&format!("tree/{name}"), d);
    }
    let (c, v) = r.scan(&["--duplicates", "--max-body-size", "4096"]);
    let d = &v["duplicates"];
    assert_eq!((d["complete"].as_bool(), len(&d["groups"])), (Some(true), 1), "{d:#}");
    assert_eq!(r.group(d, 0), [["base"], ["copy"]]);
    assert_eq!(c, 2, "exit 2 comes from the size limit of the malware scan: {}", v["counts"]["by_reason"]);
    let rd = &d["reads"];
    assert_eq!((rd["partial_reads"].as_u64(), rd["partial_bytes"].as_u64()), (Some(5), Some(5 * 2 * EDGE as u64)));
    assert_eq!((rd["full_reads"].as_u64(), rd["full_bytes"].as_u64()), (Some(3), Some(3 * n as u64)), "only base, copy and middle");
    assert_eq!(v["metrics"]["bytes_read"], 0);
}

/// Read cost on many files of one size: their ends, plus the files that are still alike.
#[test]
fn many_same_size_files_cost_their_ends_only() {
    let r = Root::new("cost");
    let (files, size) = (100u64, 1 << 20);
    for i in 0..files {
        let mut d = data(size, 7);
        // File 0 and 1 are equal, all others start differently.
        d[..8].copy_from_slice(&i.max(1).to_le_bytes());
        r.w(&format!("tree/{i:03}"), &d);
    }
    r.w("tree/unique", &data(size + 1, 7));
    let (_, v) = r.scan(&["--duplicates", "--max-body-size", "4096"]);
    let rd = &v["duplicates"]["reads"];
    assert_eq!(rd["partial_bytes"], files * 2 * EDGE as u64);
    assert_eq!(rd["full_bytes"], 2 * size as u64);
    eprintln!("read {} of {} candidate bytes", files * 2 * EDGE as u64 + 2 * size as u64, files * size as u64);
}

#[test]
fn hardlinks_are_one_copy_listed_separately() {
    let r = Root::new("links");
    r.w("tree/a", &data(9000, 1));
    fs::hard_link(r.p("tree/a"), r.p("tree/a2")).unwrap();
    let (c, v) = r.scan(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!((c, len(&d["groups"]), len(&d["hardlinks"]), d["recoverable_bytes"].as_u64()), (0, 0, 1, Some(0)), "{d:#}");
    r.w("tree/b", &data(9000, 1));
    let (_, v) = r.scan(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!((r.group(d, 0), d["redundant_copies"].as_u64()), (vec![vec!["a".into(), "a2".into()], vec!["b".to_string()]], Some(1)));
    if savings_stated(d) {
        assert_eq!(d["recoverable_bytes"], fs::metadata(r.p("tree/b")).unwrap().blocks() * 512, "one copy, not two");
    }
    let h = r.human(&[]);
    assert!(h.contains("tree/a2  (hardlink of the path above, no space recoverable)"), "{h}");
    // One path reached through two overlapping roots is neither a hardlink nor a copy.
    fs::remove_file(r.p("tree/a2")).unwrap();
    fs::remove_file(r.p("tree/b")).unwrap();
    let (_, v) = report(r.scan_cmd(&["--duplicates"]).arg(r.p("tree/a")).output().unwrap());
    let d = &v["duplicates"];
    assert_eq!((len(&d["groups"]), len(&d["hardlinks"])), (0, 0), "{d:#}");
}

#[test]
fn sparse_copies_are_confirmed_without_a_savings_claim() {
    let r = Root::new("sparse");
    r.sparse("tree/a", 1 << 20);
    r.sparse("tree/b", 1 << 20);
    if fs::metadata(r.p("tree/a")).unwrap().blocks() * 512 >= 1 << 20 {
        return; // The filesystem stores no holes.
    }
    let (c, v) = r.scan(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!((c, len(&d["groups"]), d["groups_sharing_unknown"].as_u64()), (0, 1, Some(1)), "{d:#}");
    assert_eq!((&d["groups"][0]["recoverable_bytes"], d["recoverable_bytes"].as_u64()), (&Value::Null, Some(0)));
    assert!(r.human(&[]).contains("physical sharing unknown, no savings claimed"));
}

#[test]
fn an_unreadable_member_is_unresolved_and_exit_2() {
    let r = Root::new("unreadable");
    for n in ["a", "b", "c"] {
        r.w(&format!("tree/{n}"), &data(5000, 1));
    }
    fs::set_permissions(r.p("tree/c"), fs::Permissions::from_mode(0o000)).unwrap();
    if File::open(r.p("tree/c")).is_ok() {
        return; // Running with the privileges to read it anyway.
    }
    let (c, v) = r.scan(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!((c, d["complete"].as_bool(), d["bytes_to_verify"].as_u64()), (2, Some(false), Some(5000)), "{d:#}");
    assert_eq!((causes(d), r.group(d, 0)), (vec!["permission_denied"], vec![vec!["a".to_string()], vec!["b".into()]]));
    assert_eq!(d["size_groups"]["unresolved"], 1);
}

/// Cached verdicts: the files take part, and are read only when they are candidates.
#[test]
fn cache_hits_take_part_and_only_candidates_are_read() {
    let r = Root::new("cache");
    r.w("tree/a", &data(3 * EDGE, 1));
    r.w("tree/b", &data(3 * EDGE, 1));
    r.w("tree/alone", &data(5 * EDGE, 1));
    r.compile();
    assert_eq!(r.scan_stateful(&[]).0, 0);
    let (c, v) = r.scan_stateful(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!((c, v["counts"]["files_cache_hit"].as_u64(), v["metrics"]["bytes_read"].as_u64()), (0, Some(3), Some(0)));
    assert_eq!((r.group(d, 0), d["complete"].as_bool()), (vec![vec!["a".to_string()], vec!["b".into()]], Some(true)));
    assert_eq!((d["reads"]["partial_bytes"].as_u64(), d["reads"]["full_bytes"].as_u64()), (Some(4 * EDGE as u64), Some(6 * EDGE as u64)));
    // A new file against cached ones: its digests come from the scan, theirs from reads.
    r.w("tree/new", &data(3 * EDGE, 2));
    let (_, v) = r.scan_stateful(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!((d["reads"]["digests_from_scan"].as_u64(), d["reads"]["partial_reads"].as_u64(), len(&d["groups"])), (Some(1), Some(2), 1));
}

/// The plain summary, the persisted report and the HTML page show the groups, with hostile
/// names escaped; a scan without the option says nothing about duplicates.
#[test]
fn the_summary_and_the_html_page_show_the_duplicates() {
    let r = Root::new("views");
    r.w("tree/<b>a", &data(5000, 1));
    r.w("tree/copy", &data(5000, 1));
    fs::hard_link(r.p("tree/copy"), r.p("tree/link")).unwrap();
    r.compile();
    let out = |a: &[&str]| String::from_utf8(r.cmd(a).output().unwrap().stdout).unwrap();
    let tree = r.p("tree");
    let tree = tree.to_str().unwrap();
    let plain = out(&["scan", "--format", "human", tree]);
    assert!(!plain.to_lowercase().contains("duplicate") && !out(&["report", "html"]).contains("Identical files"), "{plain}");
    let scan = out(&["scan", "--format", "human", "--duplicates", tree]);
    let (latest, page) = (out(&["report", "latest"]), out(&["report", "html"]));
    for text in [&scan, &latest, &page] {
        assert!(text.contains("1 group of identical files with 1 redundant copy"), "{text}");
    }
    assert!(page.contains("/tree/&lt;b&gt;a</li>") && page.contains("/tree/link (hardlink of the path above)"), "{page}");
    assert!(!page.contains("<b>"), "{page}");
}

/// Every file is scanned completely and only the comparison is incomplete: still exit 2.
#[test]
fn an_unresolved_group_alone_makes_exit_2_and_the_hole_budget_applies() {
    let r = Root::new("budget");
    r.sparse("tree/a", 1 << 20);
    r.sparse("tree/b", 1 << 20);
    if fs::metadata(r.p("tree/a")).unwrap().blocks() * 512 >= 1 << 20 {
        return;
    }
    r.compile();
    assert_eq!(r.scan_stateful(&[]).0, 0);
    let none = ["--sparse-hole-base", "0", "--sparse-hole-factor", "0"];
    assert_eq!(r.scan_stateful(&none).0, 0, "without --duplicates nothing is incomplete");
    let (c, v) = r.scan_stateful(&[&none[..], &["--duplicates"]].concat());
    let d = &v["duplicates"];
    assert_eq!((c, v["result"].as_str(), v["counts"]["files_incomplete"].as_u64()), (2, Some("INCOMPLETE"), Some(0)), "{d:#}");
    assert_eq!((causes(d), len(&d["groups"])), (vec!["sparse_hole_budget"; 2], 0));
    let o = r.cmd(&["report", "latest"]).output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(text.contains("the duplicate analysis is incomplete"), "{text}");
    assert!(!text.contains("stopped early") && !text.contains("not fully checked"), "every file was checked: {text}");
    let o = r.cmd(&["report", "html"]).output().unwrap();
    let page = String::from_utf8_lossy(&o.stdout).into_owned();
    for want in ["but the duplicate analysis is incomplete.  [INCOMPLETE, exit 2]", "/tree/a: sparse_hole_budget", "<td>incomplete</td>"] {
        assert!(page.contains(want), "{want}: {page}");
    }
    // The scan record and the report say the same: the files are covered, the analysis is not.
    let json = |a: &[&str]| -> Value { serde_json::from_slice(&r.cmd(a).output().unwrap().stdout).unwrap() };
    let (latest, stats) = (json(&["report", "latest", "--json"]), json(&["stats", "--json"]));
    assert_eq!((&latest["file_coverage"], &v["summary"]["file_coverage"]), (&json!("COMPLETE"), &json!("COMPLETE")));
    assert_eq!(stats["file_coverage"], json!({ "complete": 3, "partial": 0, "unknown": 0 }), "{stats:#}");
    let status = json(&["status", "--json"]).to_string();
    assert!(status.contains("duplicate analysis is incomplete") && !status.contains("not fully scanned"), "{status}");
    let health = json(&["report", "health", "--json"]).to_string();
    assert!(health.contains("no file incomplete; the duplicate analysis is incomplete"), "{health}");
}

#[test]
fn a_file_changed_during_the_scan_is_never_confirmed() {
    if !cfg!(debug_assertions) {
        return; // The race window is a debug-build fault point.
    }
    let r = Root::new("changed");
    let d = data(5000, 1);
    for n in ["a", "b", "c"] {
        r.w(&format!("tree/{n}"), &d);
    }
    let mut child = r
        .scan_cmd(&["--duplicates"])
        .env("IMVSCAN_FAULT", "delay:before_duplicates")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The same bytes again and again: only the identity (mtime, ctime) tells.
    let f = File::options().write(true).open(r.p("tree/c")).unwrap();
    while child.try_wait().unwrap().is_none() {
        f.write_all_at(&d, 0).unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    let (c, v) = report(wait(child));
    let d = &v["duplicates"];
    assert_eq!((c, causes(d), r.group(d, 0)), (2, vec!["changed_during_scan"], vec![vec!["a".to_string()], vec!["b".into()]]), "{d:#}");
}

#[test]
fn sigterm_during_the_comparison_leaves_groups_unresolved() {
    let r = Root::new("sigterm");
    // 64 GiB of holes each: equal ends, and a full digest that takes minutes.
    r.sparse("tree/x", 64 << 30);
    r.sparse("tree/y", 64 << 30);
    r.compile();
    let mut args = vec!["scan", "--duplicates", "--sparse-hole-base", "unlimited"];
    let tree = r.p("tree");
    args.push(tree.to_str().unwrap());
    let mut child = r.cmd(&args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let db = r.p("var/lib/imvscan/db/state.sqlite");
    let t0 = Instant::now();
    loop {
        assert!(child.try_wait().unwrap().is_none() && t0.elapsed() < Duration::from_secs(60), "never seen running");
        let running = rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .and_then(|c| c.query_row("SELECT COUNT(*) FROM scans WHERE status = 'running'", [], |x| x.get::<_, i64>(0)));
        if running.unwrap_or(0) > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(700));
    assert!(Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap().success());
    let (c, v) = report(wait(child));
    let d = &v["duplicates"];
    assert_eq!((c, v["interrupted"]["code"].as_u64(), d["complete"].as_bool()), (2, Some(15), Some(false)), "{d:#}");
    assert_eq!((causes(d), d["bytes_to_verify"].as_u64()), (vec!["interrupted"; 2], Some(128 << 30)));
    assert_eq!(d["reads"]["partial_reads"], 2, "the comparison had started");
}

#[test]
fn a_dying_worker_ends_the_scan_with_exit_4_not_a_hang() {
    if !cfg!(debug_assertions) {
        return;
    }
    let r = Root::new("panic");
    for i in 0..300 {
        r.w(&format!("tree/{i}"), &data(2000, i as u8));
    }
    let mut c = r.scan_cmd(&["--duplicates", "--max-body-size", "1000", "--workers", "2"]);
    let o = wait(c.env("IMVSCAN_FAULT", "duplicate_read").stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    assert_eq!(o.status.code(), Some(4));
}

/// The same detected file in several sites: every place is named, first of all groups.
#[test]
fn a_group_names_the_sites_of_its_copies() {
    let r = Root::new("sites");
    // An application below another directory, and a site without one.
    r.w("tree/shop/web/wp-includes/version.php", b"<?php\n$wp_version = '6.5';\n");
    r.w("tree/shop/web/wp-content/uploads/a.com", &eicar());
    r.w("tree/shop/web/b.com", &eicar());
    r.w("tree/plain/deep/c.com", &eicar());
    for site in ["shop/web", "plain"] {
        r.w(&format!("tree/{site}/large.bin"), &data(300_000, 1));
    }
    let (code, v) = r.scan(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!((code, &d["groups_in_several_sites"], &d["groups_to_review"]), (1, &2.into(), &1.into()));
    let g = &d["groups"][0];
    assert_eq!((&g["copies_detected"], &g["copies_suspicious"], &g["sites_total"]), (&3.into(), &0.into(), &2.into()), "{d:#}");
    let site =
        |i: usize| (g["sites"][i]["path"].as_str().unwrap().to_string(), g["sites"][i]["rule"].clone(), g["sites"][i]["copies"].clone());
    let tree = r.p("tree").to_str().unwrap().to_string();
    assert_eq!(site(0), (format!("{tree}/shop/web"), "application".into(), 2.into()));
    assert_eq!(site(1), (format!("{tree}/plain"), "directory".into(), 1.into()));
    assert_eq!(d["groups"][1]["copies_detected"], 0);
    let text = r.human(&[]);
    for part in ["2 group(s) in more than one site, 1 with a detected", "REVIEW: 3 of these copies detected", "in 2 sites"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    // Sites alone change neither the result nor the exit code.
    for f in ["shop/web/wp-content/uploads/a.com", "shop/web/b.com", "plain/deep/c.com"] {
        fs::remove_file(r.p("tree").join(f)).unwrap();
    }
    assert_eq!(r.scan(&["--duplicates"]).0, 0);
}

#[test]
fn malware_and_its_copy_are_both_detected_and_reported_as_duplicates() {
    let r = Root::new("malware");
    r.w("tree/one.com", &eicar());
    r.w("tree/two.com", &eicar());
    let (c, v) = r.scan(&["--duplicates"]);
    assert_eq!((c, v["result"].as_str(), v["counts"]["files_detected"].as_u64()), (1, Some("DETECTED"), Some(2)));
    assert_eq!(r.group(&v["duplicates"], 0), [["one.com"], ["two.com"]]);
    // A detection keeps exit 1 when the comparison is incomplete.
    fs::set_permissions(r.p("tree/two.com"), fs::Permissions::from_mode(0o000)).unwrap();
    let (c, v) = r.scan(&["--duplicates"]);
    assert_eq!((c, v["counts"]["files_detected"].as_u64().unwrap() >= 1), (1, true));
}

#[test]
fn minimum_size_and_output_limits() {
    let r = Root::new("limits");
    for i in 0..25usize {
        for side in ["l", "r"] {
            r.w(&format!("tree/{side}{i:02}"), &data(4096 * (i + 1), 1));
        }
    }
    let (_, v) = r.scan(&["--duplicates"]);
    let d = &v["duplicates"];
    assert_eq!(len(&d["groups"]), 25, "JSON has every group");
    if savings_stated(d) {
        assert_eq!(r.group(d, 0), [["l24"], ["r24"]], "most recoverable first");
    }
    let h = r.human(&[]);
    assert_eq!(h.matches("  DUPLICATE  ").count(), 20, "{h}");
    assert!(h.contains("... 5 more duplicate group(s) not shown (limit 20; all are in the JSON report)"), "{h}");
    let (_, v) = r.scan(&["--duplicates", "--duplicates-min-size", "98304"]);
    let d = &v["duplicates"];
    assert_eq!((len(&d["groups"]), d["files_below_min_size"].as_u64(), d["min_size"].as_u64()), (2, Some(46), Some(98304)));
    assert_eq!(r.scan_cmd(&["--duplicates", "--duplicates-min-size", "0"]).output().unwrap().status.code(), Some(3));
}

#[test]
fn names_that_are_not_utf8_stay_distinguishable_and_escaped() {
    let r = Root::new("names");
    for n in [&b"n\xff"[..], b"n\xfe", b"esc\x1b[31m"] {
        fs::write(r.p("tree").join(OsStr::from_bytes(n)), data(200_000, 1)).unwrap();
    }
    let (_, v) = r.scan(&["--duplicates", "--max-body-size", "1000"]);
    let copies = v["duplicates"]["groups"][0]["copies"].as_array().unwrap();
    let mut ends: Vec<String> = copies.iter().filter_map(|c| c["paths"][0]["path_hex"].as_str()).map(|h| h[h.len() - 4..].into()).collect();
    ends.sort();
    assert_eq!((copies.len(), ends), (3, vec!["6efe".to_string(), "6eff".into()]), "read back by their exact bytes");
    let h = r.human(&[]);
    assert!(h.contains(r"esc\x1b[31m") && !h.contains('\x1b') && h.contains("6eff)") && h.contains("6efe)"), "{h}");
}
