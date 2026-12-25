// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: P2 acceptance tests: incremental cache, invalidation, state database, retention, metrics, config, CLI authority and read-only diagnostics
// Implements: ADR-043, ADR-044, ADR-045, ADR-046, R38, R39
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — acceptance test design and implementation
// =============================================================================
//! P2 operational core: incremental cache, state database, reports, metrics, config,
//! CLI authority. Portable mode, synthetic data only.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        Root(r)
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
    fn raw(&self, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1").arg("--root").arg(&self.0).args(args);
        for (k, v) in env {
            c.env(k, v);
        }
        let o = c.output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        let (c, o, e) = self.raw(args, &[]);
        (c, serde_json::from_str(&o).unwrap_or(Value::Null), e)
    }
    fn scan(&self, extra: &[&str]) -> (i32, Value, String) {
        let tree = self.p("tree");
        let mut a = vec!["scan", "--all"];
        a.extend_from_slice(extra);
        a.push(tree.to_str().unwrap());
        self.run(&a)
    }
    fn compile(&self) {
        let (c, v, e) = self.run(&["signatures", "compile"]);
        assert_eq!(c, 0, "compile: {e} {v}");
    }
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.p("var/lib/imvscan/db/state.sqlite")).unwrap()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn md5hex(d: &[u8]) -> String {
    use md5::{Digest, Md5};
    hex(&Md5::digest(d))
}

const BODY_MARKER: &[u8] = b"IMVSCAN-P2-BODY-MARKER";

/// Local rules: one body (ndb) rule. Tree: 1 body detection, 2 clean files, 1 hash target.
fn setup(r: &Root) {
    r.w("etc/imvscan/rules.d/local.ndb", format!("P2.Body.Marker:0:*:{}\n", hex(BODY_MARKER)).as_bytes());
    r.w("tree/a/clean1.txt", b"nothing to see here");
    r.w("tree/a/clean2.txt", b"also clean content");
    r.w("tree/b/body.bin", &[b"prefix ".as_slice(), BODY_MARKER, b" suffix"].concat());
    r.w("tree/b/hashme.bin", b"exact content for a later hash rule");
}

fn findings(v: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| {
            f["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(move |x| (f["path"].as_str().unwrap().to_string(), x["rule_id"].as_str().unwrap().to_string()))
        })
        .collect();
    out.sort();
    out
}

#[test]
fn incremental_cache_reuses_unchanged_files_with_identical_results() {
    let r = Root::new("inc");
    setup(&r);
    r.compile();
    let (c1, v1, e1) = r.scan(&[]);
    assert_eq!(c1, 1, "{e1}");
    assert_eq!(v1["counts"]["files_cache_hit"], 0);
    assert_eq!(v1["options"]["incremental"], true);
    let (c2, v2, _) = r.scan(&[]);
    assert_eq!(c2, 1, "cached detection must still be reported");
    assert_eq!(v2["counts"]["files_cache_hit"], 4);
    assert_eq!(v2["metrics"]["bytes_read"], 0, "no file is read on a full cache hit");
    assert_eq!(findings(&v1), findings(&v2), "identical detections from cache");
    assert_eq!(v2["result"], "DETECTED");

    // Content change (size + mtime + ctime) → rescanned; others reused.
    std::thread::sleep(std::time::Duration::from_millis(20));
    r.w("tree/a/clean1.txt", &[b"now ".as_slice(), BODY_MARKER].concat());
    let (c3, v3, _) = r.scan(&[]);
    assert_eq!(c3, 1);
    assert_eq!(v3["counts"]["files_cache_hit"], 3);
    assert_eq!(findings(&v3).len(), 2);

    // Same size, content rewritten in place: ctime/mtime change → rescanned.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let p = r.p("tree/a/clean2.txt");
    let mut same = fs::read(&p).unwrap();
    same[0] ^= 0x20;
    fs::write(&p, &same).unwrap();
    let (_, v4, _) = r.scan(&[]);
    assert_eq!(v4["counts"]["files_cache_hit"], 3);

    // --full reads everything, results unchanged.
    let (_, v5, _) = r.scan(&["--full"]);
    assert_eq!(v5["counts"]["files_cache_hit"], 0);
    assert_eq!(findings(&v4), findings(&v5));

    // Deleted file: its cache row is retired.
    fs::remove_file(r.p("tree/a/clean2.txt")).unwrap();
    let (_, _, _) = r.scan(&[]);
    let n: i64 = r.db().query_row("SELECT COUNT(*) FROM cache", [], |x| x.get(0)).unwrap();
    assert_eq!(n, 3);
}

#[test]
fn rule_changes_invalidate_conservatively() {
    let r = Root::new("gen");
    setup(&r);
    r.compile();
    r.scan(&[]);
    // Hash-only change: cached body results kept, hash rules re-evaluated from stored digests
    // — but only if the digest the new rule needs was computed. The first scan had no hash
    // rules, so no digest was stored → those files must be rescanned (never assumed clean).
    let target = fs::read(r.p("tree/b/hashme.bin")).unwrap();
    r.w("etc/imvscan/rules.d/local.hdb", format!("{}:{}:P2.Hash.Target\n", md5hex(&target), target.len()).as_bytes());
    r.compile();
    let (c, v, _) = r.scan(&[]);
    assert_eq!(c, 1);
    assert!(findings(&v).iter().any(|(_, id)| id.ends_with("P2.Hash.Target")), "{v}");
    // hashme.bin: the new rule needs its MD5, which was never computed → rescanned (not assumed clean).
    // The 3 other files have sizes no hash rule can match → re-evaluated without reading.
    assert_eq!(v["counts"]["files_hash_reevaluated"], 3, "{}", v["counts"]);

    // Now digests are stored; another hash-only change uses them without reading the file.
    r.w("etc/imvscan/rules.d/local.hdb", format!("{}:{}:P2.Hash.Renamed\n", md5hex(&target), target.len()).as_bytes());
    r.compile();
    let (_, v, _) = r.scan(&[]);
    let ids = findings(&v);
    assert!(ids.iter().any(|(_, id)| id.ends_with("P2.Hash.Renamed")), "{ids:?}");
    assert!(!ids.iter().any(|(_, id)| id.ends_with("P2.Hash.Target")), "old hash rule must not survive: {ids:?}");
    assert!(ids.iter().any(|(_, id)| id.ends_with("P2.Body.Marker")), "body result kept: {ids:?}");
    assert_eq!(v["counts"]["files_hash_reevaluated"], 4);
    assert_eq!(v["metrics"]["bytes_read"], 0);

    // Body-rule change: every cached result is ineligible.
    r.w(
        "etc/imvscan/rules.d/local.ndb",
        format!("P2.Body.Marker:0:*:{}\nP2.Body.Other:0:*:{}\n", hex(BODY_MARKER), hex(b"nothing to see")).as_bytes(),
    );
    r.compile();
    let (_, v, _) = r.scan(&[]);
    assert_eq!(v["counts"]["files_cache_hit"], 0);
    assert_eq!(v["counts"]["files_hash_reevaluated"], 0);
    assert!(findings(&v).iter().any(|(_, id)| id.ends_with("P2.Body.Other")));

    // Exclusion list change also invalidates body results (suppression changes results).
    r.w("etc/imvscan/rules.d/local.ign2", b"P2.Body.Other\n");
    r.compile();
    let (_, v, _) = r.scan(&[]);
    assert_eq!(v["counts"]["files_cache_hit"], 0);
    assert!(!findings(&v).iter().any(|(_, id)| id.ends_with("P2.Body.Other")));
}

#[test]
fn incomplete_results_are_never_cached_or_clean() {
    let r = Root::new("incomp");
    setup(&r);
    let locked = r.p("tree/a/clean1.txt");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&locked).is_ok() {
        return; // running as root: permission test not meaningful
    }
    fs::remove_file(r.p("tree/b/body.bin")).unwrap();
    r.compile();
    for _ in 0..2 {
        let (c, v, _) = r.scan(&[]);
        assert_eq!(c, 2, "unreadable file → INCOMPLETE, never clean");
        assert_eq!(v["result"], "INCOMPLETE");
    }
    let n: i64 = r.db().query_row("SELECT COUNT(*) FROM cache WHERE CAST(path AS TEXT) LIKE '%clean1.txt'", [], |x| x.get(0)).unwrap();
    assert_eq!(n, 0, "incomplete results are not cached");
    let (c, _, _) = r.raw(&["report", "latest"], &[]);
    assert_eq!(c, 0);
    let (_, out, _) = r.raw(&["report", "latest"], &[]);
    assert!(out.contains("some files were not fully scanned"), "{out}");
}

#[test]
fn interrupted_scan_is_recovered_never_complete() {
    if !cfg!(debug_assertions) {
        return; // fault injection (IMVSCAN_FAULT) is compiled out of release builds
    }
    let r = Root::new("intr");
    setup(&r);
    r.compile();
    let tree = r.p("tree");
    // The process dies without running any code (SIGKILL): the record stays `running`.
    // (A panic would unwind and record the job as `failed`: tests/p3_metrics.rs.)
    let (c, _, e) = r.raw(&["scan", tree.to_str().unwrap()], &[("IMVSCAN_FAULT", "kill:before_commit")]);
    assert_eq!(c, -1, "killed by a signal: {e}");
    let st: String = r.db().query_row("SELECT status FROM scans", [], |x| x.get(0)).unwrap();
    assert_eq!(st, "running");
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1);
    assert!(e.contains("recovered 1 interrupted"), "{e}");
    let rows: Vec<String> = {
        let db = r.db();
        let mut s = db.prepare("SELECT status FROM scans ORDER BY started_unix, id").unwrap();
        s.query_map([], |x| x.get(0)).unwrap().map(|x| x.unwrap()).collect()
    };
    assert_eq!(rows, ["interrupted", "complete"]);
    // G-02: the interrupted scan's persisted report was withdrawn; only the completed one remains.
    assert_eq!(fs::read_dir(r.p("var/lib/imvscan/reports")).unwrap().count(), 1);
    let (_, v, _) = r.run(&["stats", "--json"]);
    assert_eq!(v["cumulative_counters"]["scans_interrupted_total"], 1);
    let (_, v, _) = r.run(&["report", "health", "--json"]);
    assert!(v["checks"].as_array().unwrap().iter().any(|c| c["check"] == "interrupted_scans" && c["level"] == "info"), "{v}");
}

#[test]
fn database_integrity_and_version_policy() {
    let r = Root::new("db");
    setup(&r);
    r.compile();
    r.scan(&[]);
    let (c, v, _) = r.run(&["db", "check"]);
    assert_eq!((c, v["ok"].clone()), (0, Value::Bool(true)));
    let (_, v, _) = r.run(&["db", "info"]);
    assert_eq!(v["schema_version"], imvscan::state::DB_SCHEMA_VERSION);
    // Newer schema → refused (no downgrade), scan is a configuration error, not clean.
    r.db().pragma_update(None, "user_version", 99).unwrap();
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 3, "{e}");
    assert!(e.contains("newer than this build supports"), "{e}");
    let (c, _, _) = r.run(&["db", "migrate"]);
    assert_eq!(c, 3);
    // Corrupted file → check fails, scan refuses.
    let f = r.p("var/lib/imvscan/db/state.sqlite");
    let _ = fs::remove_file(f.with_extension("sqlite-wal"));
    let _ = fs::remove_file(f.with_extension("sqlite-shm"));
    fs::write(&f, b"this is not a database").unwrap();
    let (c, v, _) = r.run(&["db", "check"]);
    assert_eq!(c, 3, "{v}");
    // D2: a damaged state database is an operational failure, not a configuration error (a
    // newer/older schema above stays a prerequisite error, exit 3). It never prevents detection:
    // the scan runs without state and this tree's detection keeps precedence (exit 1).
    let (c, v, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    assert_eq!(v["result"], "DETECTED");
    assert!(v["state_unavailable"]["reason"].is_string(), "{v}");
    assert!(e.contains("OPERATIONAL FAILURE"), "{e}");
    assert_eq!(fs::read(&f).unwrap(), b"this is not a database", "the damaged file is left unchanged");
}

/// D2 (owner 2026-12-06): a report that cannot be persisted is an operational failure.
/// With detections the security result keeps precedence: exit 1, the report is still
/// delivered on stdout, the failure is reported separately on stderr and the job is
/// recorded `failed` (never `complete`). Without detections: exit 4, no result.
#[test]
fn report_persistence_failure_keeps_detection_precedence_and_is_reported_separately() {
    let r = Root::new("d2");
    setup(&r);
    r.compile();
    // A first scan creates the state and the reports directory; then make it unwritable.
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    let reports = r.p("var/lib/imvscan/reports");
    fs::set_permissions(&reports, fs::Permissions::from_mode(0o555)).unwrap();
    let (c, v, e) = r.scan(&["--full"]);
    assert_eq!(c, 1, "detection precedence: {e}");
    assert_eq!(v["result"], "DETECTED", "the result is still delivered");
    assert!(e.contains("OPERATIONAL FAILURE"), "separate failure channel: {e}");
    let last: (String, Option<String>) = r
        .db()
        .query_row("SELECT status, failure_reason FROM scans ORDER BY started_unix DESC, id DESC LIMIT 1", [], |x| {
            Ok((x.get(0)?, x.get(1)?))
        })
        .unwrap();
    assert_eq!(last.0, "failed", "{last:?}");
    // Without detections: operational failure, exit 4, no result on stdout.
    fs::set_permissions(&reports, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_file(r.p("tree/b/body.bin")).unwrap();
    fs::set_permissions(&reports, fs::Permissions::from_mode(0o555)).unwrap();
    let (c, v, e) = r.scan(&["--full"]);
    assert_eq!(c, 4, "{e}");
    assert_eq!(v, Value::Null, "no result on stdout");
    assert!(e.contains("OPERATIONAL FAILURE"), "{e}");
    fs::set_permissions(&reports, fs::Permissions::from_mode(0o755)).unwrap();
    // Nothing was recorded complete for the failed jobs.
    let complete: i64 = r.db().query_row("SELECT count(*) FROM scans WHERE status = 'complete'", [], |x| x.get(0)).unwrap();
    assert_eq!(complete, 1, "only the first scan completed");
}

#[test]
fn retention_bounds_reports_but_not_counters() {
    let r = Root::new("ret");
    setup(&r);
    r.w("etc/imvscan/imvscan.toml", b"schema_version = 1\n[state]\nmax_reports = 2\n");
    r.compile();
    for _ in 0..4 {
        r.scan(&[]);
    }
    let n: i64 = r.db().query_row("SELECT COUNT(*) FROM scans", [], |x| x.get(0)).unwrap();
    assert_eq!(n, 2);
    let files = fs::read_dir(r.p("var/lib/imvscan/reports")).unwrap().count();
    assert_eq!(files, 2, "report files pruned with their records");
    let (_, v, _) = r.run(&["stats", "--json"]);
    assert_eq!(v["cumulative_counters"]["scans_total"], 4, "counters unaffected by retention");
    let prom = fs::read_to_string(r.p("var/lib/imvscan/metrics/imvscan.prom")).unwrap();
    assert!(prom.contains("imvscan_scans_completed_total{result=\"detected\"} 4"), "{prom}");
    let (c, v, _) = r.run(&["metrics", "validate"]);
    assert_eq!(c, 0, "{v}");
    let (_, om, _) = r.raw(&["metrics", "show", "--format", "openmetrics"], &[]);
    assert!(om.ends_with("# EOF\n"));
    assert!(om.contains("# TYPE imvscan_scans_completed counter"));
    // Persisted report is the canonical report: same scan id and counts as the record.
    let (_, latest, _) = r.run(&["report", "latest", "--json"]);
    let id = latest["scan_id"].as_str().unwrap();
    let (_, full, _) = r.run(&["report", "show", id]);
    assert_eq!(full["counts"], latest["counts"]);
    for cat in ["detections", "coverage", "performance", "feeds", "health"] {
        let (c, v, e) = r.run(&["report", cat, "--json"]);
        assert_eq!(c, 0, "report {cat}: {e} {v}");
    }
}

#[test]
fn configuration_is_strict_layered_and_traced() {
    let r = Root::new("cfg");
    setup(&r);
    r.w("etc/imvscan/imvscan.toml", b"schema_version = 1\n[scan]\nworkers = 3\n");
    r.w("etc/imvscan/conf.d/10-site.toml", b"[scan]\nmax_body_size = 65536\n");
    r.w("etc/imvscan/conf.d/20-old.toml.bak", b"garbage = [");
    let (c, v, e) = r.run(&["config", "show"]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(v["config"]["scan"]["workers"], 3);
    assert!(v["origin"]["scan.workers"].as_str().unwrap().ends_with("imvscan.toml"));
    assert!(v["origin"]["scan.max_body_size"].as_str().unwrap().ends_with("10-site.toml"));
    assert_eq!(v["origin"]["scan.yara_timeout_s"], "default");
    assert!(e.contains("ignored configuration fragment"), "{e}");
    for (bad, why) in [
        ("[scan]\nwrokers = 2\n", "unknown"),
        ("[scan]\nworkers = 0\n", "out of range"),
        ("schema_version = 2\n", "not supported"),
        ("[scan]\nroots = [\"relative/path\"]\n", "absolute"),
    ] {
        r.w("etc/imvscan/imvscan.toml", bad.as_bytes());
        let (c, v, _) = r.run(&["config", "validate"]);
        assert_eq!(c, 3, "{bad}");
        assert!(v["error"].as_str().unwrap().contains(why), "{bad}: {v}");
        let (c, _, _) = r.scan(&[]);
        assert_eq!(c, 3, "invalid configuration must stop a scan: {bad}");
    }
}

#[test]
fn memory_budget_blocks_activation() {
    let r = Root::new("mem");
    setup(&r);
    r.w("etc/imvscan/imvscan.toml", b"[limits]\nmemory_budget_mib = 1\n");
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 3);
    assert!(e.contains("memory_budget_mib"), "{e}");
    let (_, v, _) = r.run(&["signatures", "status"]);
    assert_eq!(v["current"], Value::Null, "nothing activated");
    assert_eq!(v["generations"].as_array().unwrap().len(), 1, "generation published but not active");
}

#[test]
fn rollback_and_history() {
    let r = Root::new("rb");
    setup(&r);
    r.compile();
    r.w("etc/imvscan/rules.d/local.hdb", format!("{}:5:P2.H\n", md5hex(b"hello")).as_bytes());
    r.compile();
    let (_, h, _) = r.run(&["signatures", "history"]);
    let g = h["generations"].as_array().unwrap();
    assert_eq!(g.len(), 2);
    assert_eq!(g[0]["active"], true);
    let (c, v, _) = r.run(&["signatures", "rollback"]);
    assert_eq!(c, 0);
    assert_eq!(v["activated"], g[1]["id"]);
    let (c, _, _) = r.run(&["signatures", "rollback"]);
    assert_eq!(c, 3, "no earlier generation");
}

#[test]
fn cli_authority_declares_every_command() {
    let r = Root::new("cli");
    let (c, v, _) = r.run(&["help", "--json"]);
    assert_eq!(c, 0, "every command path has a declared status: {}", v["undeclared"]);
    assert_eq!(v["undeclared"].as_array().unwrap().len(), 0);
    let (c, out, _) = r.raw(&["completion", "bash"], &[]);
    assert_eq!(c, 0);
    assert!(out.contains("imvscan") && out.contains("signatures"));
    let (c, out, _) = r.raw(&["help", "--all"], &[]);
    assert_eq!(c, 0);
    assert!(out.contains("==== imvscan report detections"));
    let (c, v, _) = r.run(&["version", "--json"]);
    assert_eq!(c, 0);
    assert_eq!(v["license"], "MPL-2.0");
    let (c, v, _) = r.run(&["doctor", "--json"]);
    assert!(c == 0 || c == 3);
    assert!(v["checks"].as_array().unwrap().iter().any(|c| c["check"] == "signature_generation" && c["level"] == "fail"));
}

#[test]
fn all_workers_failing_exits_internal_without_hanging() {
    if !cfg!(debug_assertions) {
        return; // fault injection (IMVSCAN_FAULT) is compiled out of release builds
    }
    // G-01 regression: more queued files than the work-queue capacity (workers × 64) and every
    // worker panicking must end in exit 4 promptly, never a hang and never a result.
    let r = Root::new("g01");
    r.w("rules/x.ndb", format!("X:0:*:{}\n", hex(b"never-present-marker")).as_bytes());
    for i in 0..600 {
        r.w(&format!("tree/f{i:04}.txt"), b"x");
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_imvscan"))
        .env("IMVSCAN_TEST", "1")
        .env("IMVSCAN_FAULT", "worker")
        .args(["scan", "--workers", "2", "--rules"])
        .arg(r.p("rules"))
        .arg(r.p("tree"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let t0 = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if t0.elapsed() > std::time::Duration::from_secs(30) {
            let _ = child.kill();
            panic!("scan hung after all workers failed (G-01)");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(4));
    let mut out = String::new();
    std::io::Read::read_to_string(child.stdout.as_mut().unwrap(), &mut out).unwrap();
    assert!(out.is_empty(), "no report may be produced: {out}");
}

#[test]
fn read_commands_never_create_or_modify_state() {
    // G-03 regression: status/report/metrics read through a read-only handle.
    let r = Root::new("g03");
    for args in [&["status"][..], &["report", "health"], &["metrics", "show"], &["db", "info"]] {
        let _ = r.raw(args, &[]);
    }
    assert!(!r.p("var/lib/imvscan/db/state.sqlite").exists(), "a read command created the database");
}

/// Every file, symlink and directory below `dir`: path → (mtime seconds and nanoseconds,
/// content or symlink target; directories have none). Access times are not compared.
fn tree_state(dir: &std::path::Path) -> std::collections::BTreeMap<PathBuf, (i64, i64, Option<Vec<u8>>)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let m = fs::symlink_metadata(&d).unwrap();
        out.insert(d.clone(), (m.mtime(), m.mtime_nsec(), None));
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p);
            } else if m.file_type().is_symlink() {
                let target = fs::read_link(&p).unwrap().into_os_string().into_encoded_bytes();
                out.insert(p.clone(), (m.mtime(), m.mtime_nsec(), Some(target)));
            } else {
                out.insert(p.clone(), (m.mtime(), m.mtime_nsec(), Some(fs::read(&p).unwrap())));
            }
        }
    }
    out
}

fn assert_same_tree(
    what: &str,
    a: &std::collections::BTreeMap<PathBuf, (i64, i64, Option<Vec<u8>>)>,
    b: &std::collections::BTreeMap<PathBuf, (i64, i64, Option<Vec<u8>>)>,
) {
    let keys: std::collections::BTreeSet<&PathBuf> = a.keys().chain(b.keys()).collect();
    let diff: Vec<String> = keys
        .into_iter()
        .filter(|k| a.get(*k) != b.get(*k))
        .map(|k| match (a.get(k), b.get(k)) {
            (None, _) => format!("created {}", k.display()),
            (_, None) => format!("removed {}", k.display()),
            (Some(x), Some(y)) if x.2 != y.2 => format!("content changed {}", k.display()),
            _ => format!("mtime changed {}", k.display()),
        })
        .collect();
    assert!(diff.is_empty(), "{what} modified the installation:\n{}", diff.join("\n"));
}

/// Every diagnostic and read command (`doctor`, health, status, reports, stats, `db info`,
/// `db check`, metrics) leaves every file and directory unchanged, in content and mtime.
fn run_read_commands(r: &Root, what: &str) {
    let before = tree_state(&r.0);
    for args in [
        &["doctor", "--json"][..],
        &["report", "health", "--json"],
        &["status", "--json"],
        &["stats", "--json"],
        &["report", "list", "--json"],
        &["report", "latest", "--json"],
        &["db", "info"],
        &["db", "check"],
        &["metrics", "show"],
    ] {
        let (c, out, e) = r.raw(args, &[]);
        assert!(c == 0 || c == 3, "{what}: {args:?} exit {c}: {e} {out}");
        assert_same_tree(&format!("{what}: {args:?}"), &before, &tree_state(&r.0));
    }
}

#[test]
fn diagnostics_are_read_only_with_a_live_writer_at_rest_and_after_a_crash() {
    let r = Root::new("ro");
    setup(&r);
    r.compile();
    r.scan(&[]);
    let db_file = r.p("var/lib/imvscan/db/state.sqlite");
    let (wal, shm) = (r.p("var/lib/imvscan/db/state.sqlite-wal"), r.p("var/lib/imvscan/db/state.sqlite-shm"));
    {
        // (1) A live writer holds the database: the write-ahead log has committed content and
        // the shared-memory index is in use. Readers must see that content and write nothing.
        let w = r.db();
        w.execute("INSERT INTO audit(ts, uid, action, detail) VALUES ('2026-12-13T00:00:00.000Z', 0, 'test_marker', '{}')", []).unwrap();
        assert!(fs::metadata(&wal).unwrap().len() > 0 && shm.exists(), "test premise: WAL with content and its index");
        let (c, v, e) = r.run(&["db", "info"]);
        assert_eq!(c, 0, "{e}");
        let audit: i64 = w.query_row("SELECT COUNT(*) FROM audit", [], |x| x.get(0)).unwrap();
        assert_eq!(v["audit_events"], audit, "a read-only reader sees the committed write-ahead log");
        run_read_commands(&r, "live writer");
    }
    // (2) At rest: the last writer closed, the log was checkpointed and removed. No reader
    // may create a log or an index.
    assert!(!wal.exists() && !shm.exists(), "test premise: database at rest");
    run_read_commands(&r, "at rest");
    let (c, v, _) = r.run(&["db", "check"]);
    assert_eq!((c, v["ok"].clone()), (0, Value::Bool(true)), "{v}");
    assert!(fs::metadata(&db_file).is_ok() && !wal.exists() && !shm.exists());
    // (3) Left behind by a killed writer (debug builds: fault injection).
    if cfg!(debug_assertions) {
        let (c, _, _) = r.raw(&["scan", r.p("tree").to_str().unwrap()], &[("IMVSCAN_FAULT", "kill:after_scan")]);
        assert_eq!(c, -1);
        assert!(wal.exists() && shm.exists(), "test premise: log and index left by the killed writer");
        run_read_commands(&r, "after a crash");
    }
}

#[test]
fn db_check_is_read_only_and_records_only_on_request() {
    let r = Root::new("dbck");
    setup(&r);
    r.compile();
    r.scan(&[]);
    let f = r.p("var/lib/imvscan/db/state.sqlite");
    let audits = |r: &Root| -> i64 { r.db().query_row("SELECT COUNT(*) FROM audit WHERE action = 'db_check'", [], |x| x.get(0)).unwrap() };
    let bytes = fs::read(&f).unwrap();
    let metrics = fs::read(r.p("var/lib/imvscan/metrics/imvscan.prom")).unwrap();
    let (c, v, e) = r.run(&["db", "check"]);
    assert_eq!((c, v["ok"].clone(), v["damaged"].clone()), (0, Value::Bool(true), Value::Bool(false)), "{e}");
    assert_eq!(fs::read(&f).unwrap(), bytes, "db check changed the database");
    assert!(!r.p("var/lib/imvscan/db/state.sqlite-wal").exists(), "db check created a write-ahead log");
    assert_eq!(fs::read(r.p("var/lib/imvscan/metrics/imvscan.prom")).unwrap(), metrics, "db check published metrics");
    assert_eq!(audits(&r), 0);
    // Opt-in: the result is recorded and feeds the integrity metric.
    let (c, v, e) = r.run(&["db", "check", "--record"]);
    assert_eq!((c, v["ok"].clone()), (0, Value::Bool(true)), "{e}");
    assert_eq!(audits(&r), 1);
    let prom = fs::read_to_string(r.p("var/lib/imvscan/metrics/imvscan.prom")).unwrap();
    assert!(prom.lines().any(|l| l == "imvscan_database_integrity_ok 1"), "{prom}");
}

/// An interrupted RPM upgrade leaves the administrator's file under its second name: the built-in values are
/// never used in silence. Exit codes stay, nothing is written, and an existing file ends the warning.
#[test]
fn a_configuration_kept_by_an_interrupted_upgrade_is_reported() {
    let r = Root::new("keptcfg");
    setup(&r);
    r.compile();
    let (clean, _, e) = r.scan(&[]);
    assert!(!e.contains("WARNING"), "no kept file: {e}");
    let kept = r.w("etc/imvscan/.imvscan.toml.kept-by-upgrade", b"[scan]\nworkers = 3\n");
    let conf = r.p("etc/imvscan/imvscan.toml");
    let _ = fs::remove_file(&conf);
    let command = format!("mv -n {} {}", kept.display(), conf.display());
    let configuration = |args: &[&str]| {
        let (c, v, _) = r.run(args);
        let ck = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "configuration").unwrap().clone();
        (c, ck["level"].as_str().unwrap().to_string(), ck.to_string())
    };
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, clean, "{e}");
    assert!(e.contains("imvscan: WARNING: ") && e.contains(&command), "{e}");
    for args in [&["doctor", "--json"][..], &["report", "health", "--json"]] {
        let (c, level, text) = configuration(args);
        assert_eq!((c, level.as_str()), (0, "warn"), "{args:?}: {text}");
        assert!(text.contains(&command), "{args:?}: {text}");
    }
    let (c, v, _) = r.run(&["config", "validate"]);
    assert!(c == 0 && v["notices"].to_string().contains(&command), "{v:#}");
    assert!(kept.exists() && !conf.exists(), "a read command moved the file");
    fs::write(&conf, "[scan]\nworkers = 2\n").unwrap();
    let (_, _, e) = r.scan(&[]);
    assert!(!e.contains("WARNING"), "{e}");
    assert_eq!(configuration(&["doctor", "--json"]).1, "ok");
}

/// Whatever makes every scan refuse or fail makes `doctor` FAIL, with the check that names it.
#[test]
fn doctor_fails_whenever_every_scan_is_refused() {
    let r = Root::new("drrefuse");
    setup(&r);
    r.compile();
    r.scan(&[]);
    let chmod = |rel: &str, m: u32| fs::set_permissions(r.p(rel), fs::Permissions::from_mode(m)).unwrap();
    let mode = |rel: &str| fs::metadata(r.p(rel)).unwrap().permissions().mode() & 0o7777;
    let tree = r.p("tree").to_str().unwrap().to_string();
    let probe = |what: &str, scan: &[&str], name: &str, want: i32| {
        let (c, out, e) = r.raw(scan, &[]);
        assert_eq!(c, want, "{what}: the scan was not refused: {e} {out}");
        let (c, v, _) = r.run(&["doctor", "--json"]);
        let ck = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == name);
        assert_eq!((c, ck.map(|c| c["level"].clone())), (3, Some("fail".into())), "{what}: {v:#}");
    };
    let with_path = ["scan", tree.as_str()];
    let healthy = |what: &str| {
        let (c, v, _) = r.run(&["doctor", "--json"]);
        assert_eq!(c, 0, "{what}: {v:#}");
    };
    healthy("before");
    let db = "var/lib/imvscan/db";
    let old = mode(db);
    for m in [0o777, 0o1777, 0o702] {
        chmod(db, m);
        probe(&format!("state directory {m:o}"), &with_path, "db_dir", 3);
    }
    chmod(db, old);
    healthy("mode restored");
    let set_version = |v: i64| r.db().pragma_update(None, "user_version", v).unwrap();
    let schema: i64 = r.db().pragma_query_value(None, "user_version", |x| x.get(0)).unwrap();
    set_version(99);
    probe("newer schema", &with_path, "state_database", 3);
    set_version(schema);
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nroots = [\"/proc\"]\n");
    probe("pseudo filesystem as configured root", &["scan"], "scan_roots", 3);
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nno_such_key = 1\n");
    probe("invalid configuration", &with_path, "configuration", 3);
    fs::remove_file(r.p("etc/imvscan/imvscan.toml")).unwrap();
    if rustix::process::geteuid().as_raw() != 0 {
        let old = mode("var/lib/imvscan/reports");
        chmod("var/lib/imvscan/reports", 0o555);
        // The detection still decides the exit code; the failure is on stderr.
        assert!(r.raw(&with_path, &[]).2.contains("cannot persist report"));
        probe("reports", &with_path, "reports_dir", 1);
        chmod("var/lib/imvscan/reports", old);
        // A scan refused at a read-only database at rest leaves nothing beside it that would stop
        // the scans after the correction.
        let file = format!("{db}/state.sqlite");
        let old = mode(&file);
        chmod(&file, 0o400);
        probe("database at rest", &with_path, "state_database_access", 4);
        chmod(&file, old);
        assert_eq!(r.raw(&with_path, &[]).0, 1, "corrected: scanned, with its detection");
        // Every file of the state database, with the log and the index that a running or an
        // interrupted scan leaves: whichever one is read-only, scan and doctor agree.
        let writer = r.db();
        writer.execute("INSERT INTO audit(ts, uid, action, detail) VALUES ('2026-12-13T00:00:00.000Z', 0, 'x', '{}')", []).unwrap();
        let files: Vec<String> =
            fs::read_dir(r.p(db)).unwrap().map(|e| format!("{db}/{}", e.unwrap().file_name().to_str().unwrap())).collect();
        for f in ["state.sqlite", "state.sqlite.lock", "state.sqlite-wal", "state.sqlite-shm"] {
            assert!(files.contains(&format!("{db}/{f}")), "test premise: {f} in {files:?}");
        }
        for f in &files {
            let old = mode(f);
            chmod(f, 0o400);
            probe(f, &with_path, "state_database_access", 4);
            chmod(f, old);
            assert_eq!(r.raw(&with_path, &[]).0, 1, "{f} corrected: scanned, with its detection");
        }
        drop(writer);
    }
    // A state directory that scans do not use does not stop them.
    healthy("all restored");
    r.w("etc/imvscan/imvscan.toml", b"[state]\nenabled = false\n");
    chmod(db, 0o777);
    assert_eq!(r.raw(&with_path, &[]).0, 1, "scanned, with its detection");
    healthy("state not used");
}

/// A refused access names sudo as the probable next step, and is never shown as "no scan has run". Another
/// error does not mention it.
#[test]
fn a_missing_permission_names_sudo_as_the_probable_next_step() {
    if rustix::process::geteuid().is_root() {
        return; // root is never refused
    }
    let r = Root::new("refused");
    setup(&r);
    r.compile();
    r.scan(&[]);
    let hint = "Run the same command with sudo.";
    let tree = r.p("tree").to_str().unwrap().to_string();
    let db = r.p("var/lib/imvscan/db");
    fs::set_permissions(&db, fs::Permissions::from_mode(0o000)).unwrap();
    for args in [&["report", "latest"][..], &["stats"], &["scan", &tree]] {
        let (c, _, e) = r.raw(args, &[]);
        assert!(
            (c == 3 || c == 4) && e.contains(hint) && e.contains("Permission denied") && !e.contains("There is no scan yet"),
            "{args:?}: {c} {e}"
        );
    }
    let (c, out, _) = r.raw(&["doctor"], &[]);
    assert!(c == 3 && out.contains("Next step  : a line marked FAIL names a missing permission. Probably:"), "{out}");
    assert!(!out.contains("no state database yet"), "{out}");
    fs::set_permissions(&db, fs::Permissions::from_mode(0o755)).unwrap();
    // Other errors: no word about sudo.
    for args in [&["report", "show", "SCAN-1"][..], &["signatures", "verify", "999999"], &["scan", "/nonexistent-imvscan"]] {
        let (c, _, e) = r.raw(args, &[]);
        assert!(c == 3 && !e.contains("sudo"), "{args:?}: {c} {e}");
    }
}

#[test]
fn doctor_reports_missing_directories_without_creating_them() {
    let r = Root::new("drmiss");
    let (c, v, _) = r.run(&["doctor", "--json"]);
    assert!(c == 0 || c == 3, "{v}");
    assert!(!r.p("var").exists(), "doctor created application directories");
    for name in ["signatures_dir", "db_dir", "reports_dir", "metrics_dir"] {
        let ck = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == name).unwrap_or_else(|| panic!("{name}: {v}"));
        // No provider here, so the first scan could not prepare rules: not a first start, the gaps stay warnings.
        assert_eq!(ck["level"], "warn", "{ck}");
        assert!(ck["detail"].as_str().unwrap().contains("does not exist"), "{ck}");
    }
    assert_eq!((c, v["state"].as_str()), (3, Some("FAILURE")), "no active rules and none to prepare: {v}");
    // An existing but unwritable directory is a failure, found without a write probe.
    if rustix::process::geteuid().as_raw() != 0 {
        let reports = r.p("var/lib/imvscan/reports");
        fs::create_dir_all(&reports).unwrap();
        fs::set_permissions(&reports, fs::Permissions::from_mode(0o555)).unwrap();
        let (c, v, _) = r.run(&["doctor", "--json"]);
        assert_eq!(c, 3, "{v}");
        let ck = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "reports_dir").unwrap();
        assert_eq!(ck["level"], "fail", "{ck}");
        assert!(ck["detail"].as_str().unwrap().contains("mode 0555"), "{ck}");
        fs::set_permissions(&reports, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
