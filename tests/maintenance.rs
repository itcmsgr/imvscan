// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Maintenance between scans: killed, late and postponed scans are named once, and the newest completed scan stays
// Implements: ADR-021, ADR-072
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests of the maintenance and of postponed scans
// =============================================================================
//! `imvscan maintenance run` as a timer calls it, with real processes: a scan that is killed, one that lives and one that may
//! not start. All fixtures are synthetic.

use std::fs::{self, File};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use imvscan::platform::{TryLock, try_lock_exclusive};
use imvscan::state::Db;
use rusqlite::Connection;
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Root(PrivateDir);

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl Root {
    /// An installation with one rule. A scan of `busy` takes minutes (holes, no I/O).
    fn new() -> Self {
        let r = Root(PrivateDir::new("maintenance"));
        r.w("etc/imvscan/rules.d/local.hsb", &format!("{}:*:Test.Wild:73\n", "ab".repeat(32)));
        r.w("etc/imvscan/imvscan.toml", "[scan]\nsparse_hole_base = \"unlimited\"\n");
        r.w("sites/busy/small.txt", "small");
        File::create(r.p("sites/busy/huge.bin")).unwrap().set_len(64 << 30).unwrap();
        r.w("sites/a/clean.txt", "clean");
        r.w("sites/b/clean.txt", "clean");
        let o = r.run(&["signatures", "compile"]);
        assert!(o.status.success(), "{}", text(&o.stderr));
        r
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &str) {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, d).unwrap();
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1").env_remove("IMVSCAN_FAULT").arg("--root").arg(&self.0).args(args);
        c
    }
    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        let o = self.run(args);
        serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{args:?}: {}", text(&o.stderr)))
    }
    fn scan(&self, dir: &str) -> Output {
        self.cmd(&["scan"]).arg(self.p(dir)).output().unwrap()
    }
    /// Exit code, stdout and stderr of one maintenance run.
    fn maintain(&self, more: &[&str]) -> (Option<i32>, String, String) {
        let o = self.run(&[&["maintenance", "run"], more].concat());
        (o.status.code(), text(&o.stdout), text(&o.stderr))
    }
    fn db_file(&self) -> PathBuf {
        self.p("var/lib/imvscan/db/state.sqlite")
    }
    fn sql(&self, q: &str) -> i64 {
        Connection::open(self.db_file()).unwrap().query_row(q, [], |r| r.get(0)).unwrap()
    }
    fn busy(&self) -> Running {
        let c = self.cmd(&["scan"]).arg(self.p("sites/busy")).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let c = Running(c);
        let t0 = Instant::now();
        let running = || {
            let c = Connection::open_with_flags(self.db_file(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
            c.query_row("SELECT COUNT(*) FROM scans WHERE status = 'running'", [], |x| x.get::<_, i64>(0)).ok()
        };
        while running().unwrap_or(0) == 0 {
            assert!(t0.elapsed() < Duration::from_secs(120), "the scan never started");
            std::thread::sleep(Duration::from_millis(5));
        }
        c
    }
    fn level(&self, check: &str) -> Option<String> {
        let v = self.json(&["doctor", "--json"]);
        v["checks"].as_array().unwrap().iter().find(|c| c["check"] == check).map(|c| c["level"].as_str().unwrap().to_string())
    }
}

#[test]
fn a_killed_scan_is_named_once_and_a_living_one_is_left_alone() {
    let r = Root::new();
    let scan = r.busy();
    let (code, out, err) = r.maintain(&[]);
    assert!(code == Some(0) && err.is_empty() && out.contains("no new failure"), "{code:?} {out} {err}");
    assert_eq!(r.sql("SELECT COUNT(*) FROM scans WHERE status = 'running'"), 1);
    // SIGKILL: no code of the scan runs any more.
    drop(scan);
    let (code, out, err) = r.maintain(&[]);
    assert!(code == Some(3) && err.lines().count() == 1 && err.contains("ended without a result"), "{code:?} {out} {err}");
    assert_eq!(r.sql("SELECT COUNT(*) FROM scans WHERE status = 'interrupted'"), 1);
    let counted = r.sql("SELECT value FROM counters WHERE name = 'scans_interrupted_total'");
    let (code, _, err) = r.maintain(&[]);
    assert!(code == Some(0) && err.is_empty(), "named once: {err}");
    assert_eq!(r.sql("SELECT value FROM counters WHERE name = 'scans_interrupted_total'"), counted);
    // The unit is no longer failed, but the installation still says it, until a scan completes.
    assert_eq!(r.level("last_scan").as_deref(), Some("warn"));
    assert_eq!(r.scan("sites/a").status.code(), Some(0));
    assert_eq!(r.level("last_scan"), None);
}

/// A crash between the message and the memory repeats the message; it is never lost.
#[cfg(debug_assertions)]
#[test]
fn a_run_that_dies_after_its_message_says_it_again() {
    let r = Root::new();
    drop(r.busy());
    assert_eq!(r.maintain(&[]).0, Some(3));
    drop(r.busy());
    let o = r.cmd(&["maintenance", "run"]).env("IMVSCAN_FAULT", "kill:maintenance_said").output().unwrap();
    assert!(o.status.code().is_none() && text(&o.stderr).contains("ended without a result"), "{}", text(&o.stderr));
    let (code, _, err) = r.maintain(&[]);
    assert!(code == Some(3) && err.contains("ended without a result"), "{code:?} {err}");
    assert_eq!(r.maintain(&[]).0, Some(0));
}

#[test]
fn a_postponed_scan_is_seen_in_status_doctor_maintenance_and_the_next_report() {
    let r = Root::new();
    let postponed = |r: &Root| r.json(&["status", "--json"])["postponed_scans"].clone();
    assert_eq!(r.scan("sites/b").status.code(), Some(0));
    assert_eq!(r.maintain(&[]).0, Some(0));
    assert_eq!(postponed(&r), Value::Null);
    let first = r.busy();
    let scans = r.sql("SELECT COUNT(*) FROM scans");
    for _ in 0..3 {
        assert_eq!(r.scan("sites/a").status.code(), Some(2));
    }
    assert_eq!(r.sql("SELECT COUNT(*) FROM scans"), scans, "a postponed scan is no scan");
    let v = postponed(&r);
    let a = r.p("sites/a").display().to_string();
    assert_eq!((v["times"].as_u64(), v["reason"].as_str(), &v["roots"]), (Some(3), Some("slot"), &serde_json::json!([a])), "{v}");
    assert!(v["running_scan"].as_str().unwrap().starts_with("SCAN-"), "{v}");
    let status = text(&r.run(&["status"]).stdout);
    assert!(status.contains("Postponed") && status.contains("3 scans were postponed"), "{status}");
    assert_eq!(r.level("postponed_scans").as_deref(), Some("warn"));
    let (code, _, err) = r.maintain(&[]);
    assert!(code == Some(3) && err.lines().count() == 1 && err.contains("3 scans were postponed"), "{code:?} {err}");
    assert_eq!(r.maintain(&[]).0, Some(0), "named once");
    drop(first);
    // A scan of another directory names it and does not end it.
    let o = r.scan("sites/b");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((o.status.code(), v["postponed_scans"]["times"].as_u64()), (Some(0), Some(3)), "{}", v["overview"]);
    let codes: Vec<&str> = v["overview"]["attention"].as_array().unwrap().iter().filter_map(|n| n["code"].as_str()).collect();
    assert!(codes.contains(&"scans_postponed"), "{codes:?}");
    assert_eq!(postponed(&r)["times"], 3);
    // A scan that starts in the same second as the last attempt does not count as a later one.
    std::thread::sleep(Duration::from_millis(1100));
    // One of the same directory does, and says for the last time what was missing.
    let v: Value = serde_json::from_slice(&r.scan("sites/a").stdout).unwrap();
    assert_eq!(v["postponed_scans"]["times"], 3);
    assert_eq!((postponed(&r), r.level("postponed_scans")), (Value::Null, None));
    let v: Value = serde_json::from_slice(&r.scan("sites/a").stdout).unwrap();
    assert!(v.get("postponed_scans").is_none(), "{v}");
}

/// The history cannot be written now: the exit code is the same, and it is said that nothing will name this scan later.
#[test]
fn a_postponed_scan_does_not_wait_long_for_a_database_that_is_in_use() {
    let r = Root::new();
    let _first = r.busy();
    let c = Connection::open(r.db_file()).unwrap();
    c.busy_timeout(Duration::from_secs(60)).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    let t0 = Instant::now();
    let o = r.scan("sites/a");
    let e = text(&o.stderr);
    assert!(o.status.code() == Some(2) && e.contains("DEFERRED (slot)") && o.stdout.is_empty(), "{e}");
    assert!(e.lines().count() == 2 && e.contains("this postponed scan was not recorded, so imvscan status will not name it: "), "{e}");
    assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());
    c.execute_batch("ROLLBACK").unwrap();
    assert_eq!(r.json(&["status", "--json"])["postponed_scans"], Value::Null);
}

#[test]
fn a_scan_that_does_not_come_is_named_only_when_it_is_expected() {
    let r = Root::new();
    assert_eq!(r.scan("sites/a").status.code(), Some(0));
    assert_eq!(r.maintain(&["--expect-scan-within", "26"]).0, Some(0));
    let day = "UPDATE scans SET started_unix = started_unix - 172800, completed_unix = completed_unix - 172800";
    Connection::open(r.db_file()).unwrap().execute(day, []).unwrap();
    assert_eq!(r.maintain(&[]).0, Some(0), "without a time nothing is expected");
    let (code, _, err) = r.maintain(&["--expect-scan-within", "26"]);
    assert!(code == Some(3) && err.contains("no scan has completed for 48 hours"), "{code:?} {err}");
    assert_eq!(r.maintain(&["--expect-scan-within", "26"]).0, Some(0));
    assert_eq!(r.level("expected_scan").as_deref(), Some("warn"));
    assert_eq!(r.scan("sites/a").status.code(), Some(0));
    assert_eq!(r.level("expected_scan"), None);
}

/// Without the history nobody can know whether a scan has completed: that is no "nothing to do" for somebody who asked.
#[test]
fn without_the_history_an_expected_scan_is_a_failure() {
    let r = Root::new();
    r.w("etc/imvscan/conf.d/state.toml", "[state]\nenabled = false\n");
    let (code, out, _) = r.maintain(&[]);
    assert!(code == Some(0) && out.contains("state.enabled = false"), "nobody asked, as the timer of the package: {code:?} {out}");
    for _ in 0..2 {
        let (code, out, err) = r.maintain(&["--expect-scan-within", "26"]);
        assert!(code == Some(3) && out.is_empty() && err.contains("state.enabled = false"), "{code:?} {out} {err}");
    }
    assert!(!r.db_file().exists());
}

#[test]
fn a_database_that_is_not_there_is_not_made_and_a_damaged_one_is_not_changed() {
    let r = Root::new();
    let (code, out, _) = r.maintain(&[]);
    assert!(code == Some(0) && out.contains("Nothing to maintain") && !r.db_file().exists(), "{code:?} {out}");
    assert_eq!(r.scan("sites/a").status.code(), Some(0));
    fs::write(r.db_file(), "not a database, but longer than nothing").unwrap();
    for end in ["-wal", "-shm"] {
        let _ = fs::remove_file(r.p(&format!("var/lib/imvscan/db/state.sqlite{end}")));
    }
    let (code, _, err) = r.maintain(&[]);
    assert!(code == Some(4) && err.contains("OPERATIONAL FAILURE"), "{code:?} {err}");
    assert_eq!(fs::read(r.db_file()).unwrap(), b"not a database, but longer than nothing");
    fs::remove_file(r.db_file()).unwrap();
    for _ in 0..2 {
        let (code, _, err) = r.maintain(&[]);
        assert!(code == Some(3) && err.contains("is missing, but there was one before"), "{code:?} {err}");
    }
    assert!(!r.db_file().exists());
}

#[test]
fn a_second_run_does_nothing() {
    let r = Root::new();
    drop(r.busy());
    let lock = r.p("run/imvscan/locks/maintenance.lock");
    let Ok(TryLock::Held(held)) = try_lock_exclusive(&lock) else { panic!("no lock") };
    let (code, out, err) = r.maintain(&[]);
    assert!(code == Some(2) && out.is_empty() && err.contains("DEFERRED: another maintenance run"), "{code:?} {out} {err}");
    assert_eq!(r.sql("SELECT COUNT(*) FROM scans WHERE status = 'running'"), 1);
    drop(held);
    assert_eq!(r.maintain(&[]).0, Some(3));
}

/// Old records go, but never the newest completed scan, its report and its findings.
#[test]
fn retention_keeps_the_newest_completed_scan() {
    const DAY: i64 = 86_400;
    const NOW: i64 = 1_800_000_000;
    // Start of each scan in the order of its record, days kept, number kept, the clock of the retention, what stays.
    type Scans = &'static [(&'static str, &'static str, i64)];
    let cases: [(Scans, u32, u32, i64, &[&str]); 5] = [
        (&[("old", "complete", NOW - 300 * DAY), ("last", "complete", NOW - 200 * DAY)], 90, 100, NOW, &["last"]),
        (
            &[("good", "complete", NOW - 9), ("f1", "failed", NOW - 3), ("f2", "failed", NOW - 2), ("f3", "failed", NOW - 1)],
            90,
            2,
            NOW,
            &["f2", "f3", "good"],
        ),
        // The clock of this run is ten years ahead.
        (&[("old", "complete", NOW - DAY), ("last", "complete", NOW)], 90, 100, NOW + 3650 * DAY, &["last"]),
        // It was ahead when one scan ran, so this one looks newer than the scan after it.
        (
            &[("ahead", "complete", NOW + 3650 * DAY), ("mid", "complete", NOW - 2), ("last", "complete", NOW - 1)],
            90,
            1,
            NOW,
            &["ahead", "last"],
        ),
        // Inside and outside of the limit.
        (
            &[("out", "complete", NOW - 90 * DAY - 1), ("in", "complete", NOW - 90 * DAY), ("last", "complete", NOW)],
            90,
            100,
            NOW,
            &["in", "last"],
        ),
    ];
    for (i, (scans, days, number, now, stay)) in cases.into_iter().enumerate() {
        let d = PrivateDir::new("retention");
        let mut db = Db::open(&d.join("state.sqlite")).unwrap();
        let c = Connection::open(d.join("state.sqlite")).unwrap();
        for (id, status, start) in scans {
            let sql = "INSERT INTO scans(id, started_at, started_unix, completed_unix, status, pid, boot_id, mode, roots, report_path) \
                       VALUES (?1, 'x', ?2, ?2, ?3, 1, 'b', 'system', '[]', ?1)";
            c.execute(sql, rusqlite::params![id, start, status]).unwrap();
        }
        let removed = db.apply_retention(now, days, number).unwrap();
        let mut left: Vec<String> = db.scans_since(0).unwrap().into_iter().map(|s| s.id).collect();
        left.sort();
        assert_eq!(left, stay, "case {i}");
        assert_eq!(removed.len() + left.len(), scans.len(), "case {i}");
        assert!(removed.iter().all(|r| !left.contains(r)), "case {i}: {removed:?}");
    }
}
