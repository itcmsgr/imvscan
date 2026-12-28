// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Concurrency, interruption, kill, job-liveness and resource-exhaustion tests: no interrupted or failed scan ever has a completion record or a published report
// Implements: ADR-036, ADR-044, ADR-045, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — concurrency and interruption test design and implementation
// =============================================================================
//! P3 concurrency, interruption and resource-exhaustion regression tests (portable mode,
//! synthetic data only).
//!
//! Invariant checked after every scenario (`assert_consistent`): no interrupted, failed or
//! killed scan ever has a `complete` record or a published report file; every `complete`
//! record has exactly its published report; every published report belongs to a `complete`
//! record; a partial report (`<id>.partial.json`) exists only for, and linked from, an
//! `interrupted` record. Fault injection (`IMVSCAN_FAULT`) exists in debug builds only.

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = Root(PrivateDir::new(tag));
        // These tests are about scans that run side by side; the default is one at a time.
        r.w("etc/imvscan/imvscan.toml", b"[limits]\ncoordination = \"none\"\n");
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
    fn cmd(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args);
        for (k, v) in env {
            c.env(k, v);
        }
        c
    }
    fn raw(&self, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
        let o = self.cmd(args, env).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn scan_args(&self, extra: &[&str]) -> Vec<String> {
        let mut a: Vec<String> = vec!["scan".into(), "--all".into()];
        a.extend(extra.iter().map(|s| s.to_string()));
        a.push(self.p("tree").to_string_lossy().into_owned());
        a
    }
    fn scan_env(&self, extra: &[&str], env: &[(&str, &str)]) -> (i32, Value, String) {
        let a = self.scan_args(extra);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let (c, o, e) = self.raw(&a, env);
        (c, serde_json::from_str(&o).unwrap_or(Value::Null), e)
    }
    fn scan(&self, extra: &[&str]) -> (i32, Value, String) {
        self.scan_env(extra, &[])
    }
    fn spawn_scan(&self, extra: &[&str]) -> Child {
        let a = self.scan_args(extra);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        self.cmd(&a, &[]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
    }
    fn compile(&self) -> String {
        let (c, o, e) = self.raw(&["signatures", "compile"], &[]);
        assert_eq!(c, 0, "compile: {e} {o}");
        let v: Value = serde_json::from_str(&o).unwrap();
        v["generation"].as_str().unwrap().to_string()
    }
    fn db_path(&self) -> PathBuf {
        self.p("var/lib/imvscan/db/state.sqlite")
    }
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open_with_flags(self.db_path(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
    }
    fn rows(&self) -> Vec<(String, String, Option<String>)> {
        if !self.db_path().exists() {
            return Vec::new();
        }
        let db = self.db();
        let mut s = db.prepare("SELECT id, status, report_path FROM scans ORDER BY started_unix, id").unwrap();
        s.query_map([], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?))).unwrap().map(|x| x.unwrap()).collect()
    }
    fn counter(&self, name: &str) -> i64 {
        self.db().query_row("SELECT value FROM counters WHERE name = ?1", [name], |x| x.get(0)).unwrap_or(0)
    }
    /// Published report files (`<id>.json`; hidden staging names excluded).
    fn reports(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.p("var/lib/imvscan/reports"))
            .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !n.starts_with('.')).collect())
            .unwrap_or_default();
        v.sort();
        v
    }
    fn hidden_reports(&self) -> Vec<String> {
        fs::read_dir(self.p("var/lib/imvscan/reports"))
            .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with('.')).collect())
            .unwrap_or_default()
    }
    /// Wait until a `running` scan record exists (the scan is past its load phase).
    fn wait_running(&self, child: &mut Child) -> bool {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            if let Some(s) = child.try_wait().unwrap() {
                panic!("scan ended before it was observed running: {s:?}");
            }
            if self.db_path().exists()
                && let Ok(n) = self.db().query_row("SELECT COUNT(*) FROM scans WHERE status = 'running'", [], |x| x.get::<_, i64>(0))
                && n > 0
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// The completion invariant (see module doc).
    fn assert_consistent(&self) {
        let rows = self.rows();
        let files = self.reports();
        for (id, status, rp) in &rows {
            let name = format!("{id}.json");
            if status == "complete" {
                let rp = rp.as_ref().unwrap_or_else(|| panic!("complete record {id} without report path"));
                let v: Value =
                    serde_json::from_slice(&fs::read(rp).unwrap_or_else(|e| panic!("complete record {id}: report {rp}: {e}"))).unwrap();
                assert_eq!(v["scan_id"], id.as_str());
                assert!(files.contains(&name));
            } else {
                assert!(!files.contains(&name), "{status} scan {id} has a published report claiming completeness");
                if let Some(rp) = rp {
                    assert_eq!(status, "interrupted", "{status} scan {id} links a report");
                    let v: Value =
                        serde_json::from_slice(&fs::read(rp).unwrap_or_else(|e| panic!("{id}: partial report {rp}: {e}"))).unwrap();
                    assert_eq!((v["scan_id"].as_str(), v["complete"].as_bool()), (Some(id.as_str()), Some(false)), "{rp}");
                }
            }
        }
        for f in &files {
            if let Some(id) = f.strip_suffix(".partial.json") {
                assert!(
                    rows.iter().any(|(i, s, rp)| i == id && s == "interrupted" && rp.as_deref().is_some_and(|p| p.ends_with(f.as_str()))),
                    "partial report {f} is not linked from an interrupted record (rows {rows:?})"
                );
                continue;
            }
            let id = f.trim_end_matches(".json");
            assert!(rows.iter().any(|(i, s, _)| i == id && s == "complete"), "report {f} has no complete record (rows {rows:?})");
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const MARKER: &[u8] = b"IMVSCAN-P3-BODY-MARKER";

/// One body rule; `n` clean files plus one detection.
fn setup(r: &Root, n: usize) {
    r.w("etc/imvscan/rules.d/local.ndb", format!("P3.Body.Marker:0:*:{}\n", hex(MARKER)).as_bytes());
    for i in 0..n {
        r.w(&format!("tree/d{}/f{i:05}.txt", i % 16), format!("clean file {i}").as_bytes());
    }
    r.w("tree/hit.bin", &[b"x ".as_slice(), MARKER, b" y"].concat());
}

/// Wait with a deadline while draining stdout/stderr (a large report must not block on a full pipe).
fn wait(child: Child, limit: Duration) -> (std::process::ExitStatus, String, String) {
    let pid = child.id().to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(limit) {
        Ok(o) => {
            let o = o.unwrap();
            (o.status, String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
        }
        Err(_) => {
            let _ = Command::new("kill").args(["-KILL", &pid]).status();
            panic!("process did not finish within {limit:?}");
        }
    }
}

// ───────────────────────────── fault points ─────────────────────────────

#[test]
fn every_fault_point_exits_internal_without_completion_record_or_report() {
    if !cfg!(debug_assertions) {
        return; // fault injection is compiled out of release builds
    }
    for point in ["after_load", "after_scan", "worker", "before_report", "before_commit"] {
        let r = Root::new(point);
        setup(&r, 20);
        r.compile();
        let (c, v, e) = r.scan_env(&[], &[("IMVSCAN_FAULT", point)]);
        assert_eq!(c, 4, "{point}: {e}");
        assert_eq!(v, Value::Null, "{point}: no report on stdout");
        assert!(r.rows().iter().all(|(_, s, _)| s != "complete"), "{point}: complete record after a fault: {:?}", r.rows());
        assert!(r.reports().is_empty(), "{point}: report left behind after a fault: {:?}", r.reports());
        r.assert_consistent();
        // A panic unwinds through the job's FailGuard: the begun record is `failed` (metrics
        // track, schema v2), never `complete` and never `interrupted` (that needs a dead process).
        // Next run: the new scan completes.
        let (c, v, e) = r.scan(&[]);
        assert_eq!(c, 1, "{point}: {e}");
        assert_eq!(v["result"], "DETECTED");
        let st: Vec<String> = r.rows().into_iter().map(|x| x.1).collect();
        let want: &[&str] = if point == "after_load" { &["complete"] } else { &["failed", "complete"] };
        assert_eq!(st, want, "{point}");
        assert_eq!(r.reports().len(), 1, "{point}");
        assert!(r.hidden_reports().is_empty(), "{point}: staging leftovers {:?}", r.hidden_reports());
        assert_eq!(r.counter("scans_total"), 1, "{point}");
        assert_eq!(r.counter("scans_failed_total"), (point != "after_load") as i64, "{point}");
        assert_eq!(r.counter("scans_interrupted_total"), 0, "{point}");
        r.assert_consistent();
    }
}

#[test]
fn fault_after_commit_keeps_complete_record_and_publishes_report_on_recovery() {
    if !cfg!(debug_assertions) {
        return;
    }
    let r = Root::new("aftercommit");
    setup(&r, 5);
    r.compile();
    let (c, _, e) = r.scan_env(&[], &[("IMVSCAN_FAULT", "after_commit")]);
    assert_eq!(c, 4, "{e}");
    let rows = r.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, "complete", "the commit happened; the record is complete");
    // The next stateful run settles the staged report of the committed scan.
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    assert_eq!(r.reports().len(), 2);
    assert!(r.hidden_reports().is_empty());
    r.assert_consistent();
    let (c, out, e) = r.raw(&["report", "show", &rows[0].0], &[]);
    assert_eq!(c, 0, "{e}");
    assert!(out.contains(&rows[0].0));
}

// ───────────────────────────── kill / interrupt ─────────────────────────────

fn kill(child: &Child, sig: &str) {
    let st = Command::new("kill").args([sig, &child.id().to_string()]).status().unwrap();
    assert!(st.success());
}

/// One scan of a 6000-file tree, signalled with each of `sigs` once it is running. `None`
/// if it finished before the first signal arrived (the scenario was then not exercised).
fn interrupted_scan(r: &Root, sigs: &[&str]) -> Option<(i32, Value, String)> {
    setup(r, 6000);
    r.compile();
    let mut child = r.spawn_scan(&["--workers", "1", "--full"]);
    assert!(r.wait_running(&mut child), "scan never reached the running state");
    for sig in sigs {
        kill(&child, sig);
    }
    let (st, out, e) = wait(child, Duration::from_secs(60));
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{sigs:?}: no report on stdout ({st:?}): {e}"));
    if v["complete"] == true {
        eprintln!("{sigs:?}: scan completed before the signal; scenario not exercised");
        r.assert_consistent();
        return None;
    }
    Some((st.code().unwrap_or_else(|| panic!("{sigs:?}: died by a signal instead of stopping: {st:?}")), v, e))
}

/// status, result, exit_code, files_scanned, files_detected, report_path
type JobRow = (String, Option<String>, Option<i64>, Option<i64>, Option<i64>, Option<String>);

/// The interrupted job: exit code in the contract, partial report on stdout and on disk, and
/// an `interrupted` record holding the same partial counts.
fn assert_interrupted(r: &Root, c: i32, v: &Value, e: &str, signo: u64, case: &str) {
    assert_eq!(v["interrupted"]["code"], signo, "{case}: {v}");
    let detected = v["counts"]["files_detected"].as_u64().unwrap() > 0;
    let (want_code, want_result) = if detected { (1, "DETECTED") } else { (2, "INCOMPLETE") };
    assert_eq!((c, v["exit_code"].as_i64(), v["result"].as_str()), (want_code, Some(want_code as i64), Some(want_result)), "{case}: {e}");
    let scanned = v["counts"]["files_scanned"].as_i64().unwrap();
    assert!(scanned < 6001, "{case}: partial coverage expected, {scanned} files scanned");
    assert!(e.contains("scan INTERRUPTED by"), "{case}: {e}");
    let id = v["scan_id"].as_str().unwrap();
    let db = r.db();
    let row: JobRow = db
        .query_row("SELECT status, result, exit_code, files_scanned, files_detected, report_path FROM scans WHERE id = ?1", [id], |x| {
            Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, x.get(5)?))
        })
        .unwrap();
    assert_eq!(
        (row.0.as_str(), row.1.as_deref(), row.2, row.3, row.4),
        ("interrupted", Some(want_result), Some(want_code as i64), Some(scanned), v["counts"]["files_detected"].as_i64()),
        "{case}"
    );
    let rp = row.5.unwrap_or_else(|| panic!("{case}: no partial report linked"));
    assert!(rp.ends_with(&format!("{id}.partial.json")), "{case}: {rp}");
    let saved: Value = serde_json::from_slice(&fs::read(&rp).unwrap()).unwrap();
    assert_eq!(&saved, v, "{case}: the persisted partial report is the reported one");
    assert_eq!(r.counter("scans_interrupted_total"), 1, "{case}");
    assert_eq!(r.counter("scans_total"), 0, "{case}: an interrupted scan is not a completed scan");
    let audits: i64 = db.query_row("SELECT COUNT(*) FROM audit WHERE action = 'scan_interrupted'", [], |x| x.get(0)).unwrap();
    assert_eq!(audits, 1, "{case}");
    let (_, o, _) = r.raw(&["report", "health", "--json"], &[]);
    let h: Value = serde_json::from_str(&o).unwrap();
    assert!(h["checks"].as_array().unwrap().iter().any(|c| c["check"] == "last_scan" && c["level"] == "warn"), "{case}: {h}");
    r.assert_consistent();
    // The next scan has nothing to recover and completes normally.
    let (c, v2, e) = r.scan(&[]);
    assert_eq!((c, v2["complete"].clone()), (1, Value::Bool(true)), "{case}: {e}");
    assert!(!e.contains("recovered"), "{case}: {e}");
    r.assert_consistent();
}

#[test]
fn sigint_and_sigterm_stop_the_scan_with_partial_counts_and_an_interrupted_record() {
    for (sig, signo) in [("-INT", 2), ("-TERM", 15)] {
        let r = Root::new(&format!("sig{}", &sig[1..]));
        if let Some((c, v, e)) = interrupted_scan(&r, &[sig]) {
            assert_interrupted(&r, c, &v, &e, signo, sig);
        }
    }
}

#[test]
fn repeated_signals_are_absorbed_and_leave_one_consistent_record() {
    let r = Root::new("sigrep");
    if let Some((c, v, e)) = interrupted_scan(&r, &["-TERM", "-INT", "-TERM", "-INT"]) {
        // The first signal decides; the job records one interruption and the database is intact.
        let code = v["interrupted"]["code"].as_u64().unwrap();
        assert!(code == 2 || code == 15, "{v}");
        assert_interrupted(&r, c, &v, &e, code, "repeated");
        let (c, ck, _) = r.raw(&["db", "check"], &[]);
        assert_eq!(c, 0, "{ck}");
    }
}

#[test]
fn sigkill_during_scan_leaves_a_stale_record_recovered_as_interrupted() {
    use std::os::unix::process::ExitStatusExt;
    let r = Root::new("killKILL");
    setup(&r, 6000);
    r.compile();
    let mut child = r.spawn_scan(&["--workers", "2", "--full"]);
    assert!(r.wait_running(&mut child), "scan never reached the running state");
    kill(&child, "-KILL");
    let (st, out, _) = wait(child, Duration::from_secs(60));
    if st.code() == Some(1) {
        eprintln!("SIGKILL: scan completed before the signal; scenario not exercised");
        r.assert_consistent();
        return;
    }
    assert_eq!(st.signal(), Some(9), "expected death by SIGKILL, got {st:?}");
    assert!(out.is_empty(), "no report after a kill");
    assert!(r.rows().iter().all(|(_, s, _)| s == "running"), "{:?}", r.rows());
    assert!(r.reports().is_empty());
    // The killed job is never reported as running OK: health and status prove it stale
    // (its process is gone) without changing the record (they are read-only).
    let id = r.rows()[0].0.clone();
    assert_stale(&r, &id, "SIGKILL");
    assert!(r.rows().iter().all(|(_, s, _)| s == "running"), "health or status changed the record");
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    assert!(e.contains("recovered 1 interrupted"), "{e}");
    let st: Vec<String> = r.rows().into_iter().map(|x| x.1).collect();
    assert_eq!(st, ["interrupted", "complete"]);
    r.assert_consistent();
}

/// `report health` and `status` show the `running` record `id` as stale, never as running OK.
fn assert_stale(r: &Root, id: &str, case: &str) {
    let (c, o, e) = r.raw(&["report", "health", "--json"], &[]);
    let v: Value = serde_json::from_str(&o).unwrap_or_else(|_| panic!("{case}: {e} {o}"));
    assert!(c == 0 || c == 3, "{case}: {e}");
    let ck = v["checks"].as_array().unwrap().iter().find(|c| c["detail"].as_str().is_some_and(|d| d.contains(id))).cloned();
    let ck = ck.unwrap_or_else(|| panic!("{case}: no health check names {id}: {v}"));
    assert_eq!(ck["level"], "warn", "{case}: {ck}");
    assert!(ck["detail"].as_str().unwrap().contains("STALE"), "{case}: {ck}");
    assert_ne!(v["status"], "ok", "{case}: health must not be OK with an unproven running job: {v}");
    let (_, o, e) = r.raw(&["status", "--json"], &[]);
    let v: Value = serde_json::from_str(&o).unwrap_or_else(|_| panic!("{case}: {e} {o}"));
    assert_eq!((v["last_scan"]["id"].as_str(), v["last_scan"]["status"].as_str()), (Some(id), Some("stale")), "{case}: {v}");
}

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string()
}

/// Start time of `pid` in clock ticks after boot (`/proc/<pid>/stat` field 22).
fn start_ticks(pid: u32) -> i64 {
    let s = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = &s[s.rfind(')').unwrap() + 1..];
    rest.split_whitespace().nth(19).unwrap().parse().unwrap()
}

/// A long-running stand-in process whose argv[0] is `argv0`.
fn stand_in(argv0: &str) -> Child {
    use std::os::unix::process::CommandExt;
    Command::new("sleep").arg0(argv0).arg("120").stdin(Stdio::null()).spawn().unwrap()
}

/// Record a `running` job as a scan would (boot id, pid and, where recorded, process start time).
fn insert_running(r: &Root, id: &str, pid: u32, start: Option<i64>) {
    let db = rusqlite::Connection::open(r.db_path()).unwrap();
    db.execute(
        "INSERT INTO scans(id, started_at, started_unix, status, pid, boot_id, mode, roots) \
         VALUES (?1, '2099-01-01T00:00:00.000Z', 4070908800, 'running', ?2, ?3, 'portable', '[]')",
        rusqlite::params![id, pid, boot_id()],
    )
    .unwrap();
    let has_start: bool = db.prepare("SELECT 1 FROM pragma_table_info('scans') WHERE name = 'proc_start'").unwrap().exists([]).unwrap();
    assert!(has_start || imvscan::state::DB_SCHEMA_VERSION < 3, "schema v3 records the process start time");
    if has_start {
        db.execute("UPDATE scans SET proc_start = ?2 WHERE id = ?1", rusqlite::params![id, start]).unwrap();
    }
}

#[test]
fn running_record_without_its_process_is_stale_never_running_ok() {
    let r = Root::new("live");
    setup(&r, 3);
    r.compile();
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    // Dead pid: the process has exited and been reaped.
    let mut gone = Command::new("true").spawn().unwrap();
    let dead = gone.id();
    gone.wait().unwrap();
    // Reused pid: the pid now belongs to another process (here even one named like the
    // scanner, which the former argv[0] test accepted), started at another time.
    let mut reused = stand_in(env!("CARGO_BIN_EXE_imvscan"));
    // Renamed process: a process that calls itself `imvscan`, started at another time.
    let mut renamed = stand_in("imvscan");
    let cases = [
        ("SCAN-4070908800000-1", dead, Some(12345)),
        ("SCAN-4070908800000-2", reused.id(), Some(start_ticks(reused.id()) - 1)),
        ("SCAN-4070908800000-3", renamed.id(), Some(start_ticks(renamed.id()) + 1)),
    ];
    for (id, pid, start) in cases {
        insert_running(&r, id, pid, start);
        assert_stale(&r, id, id);
        let (c, _, e) = r.scan(&[]);
        assert_eq!(c, 1, "{e}");
        assert!(e.contains(&format!("recovered 1 interrupted scan record(s): {id}")), "{id}: {e}");
        let st: String = r.db().query_row("SELECT status FROM scans WHERE id = ?1", [id], |x| x.get(0)).unwrap();
        assert_eq!(st, "interrupted", "{id}");
        r.assert_consistent();
    }
    // Control: the recorded process exists with the recorded start time, whatever its name:
    // the job is running, and it is not recovered as interrupted.
    let mut alive = stand_in("renamed-scanner-binary");
    insert_running(&r, "SCAN-4070908800000-4", alive.id(), Some(start_ticks(alive.id())));
    let (_, o, _) = r.raw(&["report", "health", "--json"], &[]);
    let v: Value = serde_json::from_str(&o).unwrap();
    let ck = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "last_scan").unwrap();
    assert_eq!(ck["level"], "ok", "{ck}");
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    assert!(!e.contains("recovered"), "a live job was recovered as interrupted: {e}");
    // Legacy record (no start time) whose pid exists: unproven, so never OK, and not recovered.
    rusqlite::Connection::open(r.db_path())
        .unwrap()
        .execute("UPDATE scans SET proc_start = NULL WHERE id = 'SCAN-4070908800000-4'", [])
        .unwrap();
    let (_, o, _) = r.raw(&["report", "health", "--json"], &[]);
    let v: Value = serde_json::from_str(&o).unwrap();
    let ck = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "last_scan").unwrap();
    assert_eq!(ck["level"], "warn", "{ck}");
    assert!(ck["detail"].as_str().unwrap().contains("cannot be verified"), "{ck}");
    let (_, o, _) = r.raw(&["status", "--json"], &[]);
    assert_eq!(serde_json::from_str::<Value>(&o).unwrap()["last_scan"]["status"], "running_unverified");
    for c in [&mut reused, &mut renamed, &mut alive] {
        let _ = c.kill();
        let _ = c.wait();
    }
}

// ───────────────────────────── concurrency ─────────────────────────────

#[test]
fn concurrent_stateful_scans_on_same_root_and_db_are_both_correct() {
    let r = Root::new("conc");
    let n = 400;
    setup(&r, n);
    r.compile();
    let files = (n + 1) as i64;
    for round in 0..3 {
        let a = r.spawn_scan(&["--workers", "3"]);
        let b = r.spawn_scan(&["--workers", "2"]);
        let (sa, oa, ea) = wait(a, Duration::from_secs(120));
        let (sb, ob, eb) = wait(b, Duration::from_secs(120));
        assert_eq!(sa.code(), Some(1), "round {round} A: {ea}");
        assert_eq!(sb.code(), Some(1), "round {round} B: {eb}");
        for (o, tag) in [(&oa, "A"), (&ob, "B")] {
            let v: Value = serde_json::from_str(o).unwrap();
            assert_eq!(v["counts"]["files_discovered"], files, "round {round} {tag}");
            assert_eq!(v["counts"]["files_detected"], 1, "round {round} {tag}");
            assert_eq!(v["result"], "DETECTED");
        }
    }
    let rows = r.rows();
    assert_eq!(rows.len(), 6);
    assert!(rows.iter().all(|x| x.1 == "complete"), "{rows:?}");
    r.assert_consistent();
    // Counters are exact sums of the six records.
    let db = r.db();
    let sum = |col: &str| -> i64 { db.query_row(&format!("SELECT SUM({col}) FROM scans"), [], |x| x.get(0)).unwrap() };
    assert_eq!(r.counter("scans_total"), 6);
    assert_eq!(r.counter("scans_detected_total"), 6);
    assert_eq!(r.counter("files_discovered_total"), 6 * files);
    assert_eq!(r.counter("files_discovered_total"), sum("files_discovered"));
    assert_eq!(r.counter("files_scanned_total"), sum("files_scanned"));
    assert_eq!(r.counter("files_cache_hit_total"), sum("files_cache_hit"));
    assert_eq!(r.counter("findings_total"), sum("findings"));
    // Cache: exactly one row per file, and a following scan reuses every one of them.
    let cached: i64 = db.query_row("SELECT COUNT(*) FROM cache", [], |x| x.get(0)).unwrap();
    assert_eq!(cached, files);
    drop(db);
    let (c, v, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    assert_eq!(v["counts"]["files_cache_hit"], files, "cache must be consistent after concurrent scans");
}

#[test]
fn compile_during_scan_scan_keeps_pinned_generation_and_compile_is_serialized() {
    use std::os::fd::AsFd;
    let r = Root::new("pin");
    setup(&r, 6000);
    let g1 = r.compile();
    let mut child = r.spawn_scan(&["--workers", "1", "--full"]);
    assert!(r.wait_running(&mut child));
    // New rules + compile + activate while the scan runs.
    r.w("etc/imvscan/rules.d/local.ndb", format!("P3.Body.Other:0:*:{}\n", hex(b"another-marker-xyz")).as_bytes());
    let (c, o, e) = r.raw(&["signatures", "compile"], &[]);
    let overlapped = child.try_wait().unwrap().is_none();
    assert_eq!(c, 0, "compile must not be blocked by a running scan: {e} {o}");
    let g2 = serde_json::from_str::<Value>(&o).unwrap()["generation"].as_str().unwrap().to_string();
    assert_ne!(g1, g2);
    let (st, out, err) = wait(child, Duration::from_secs(120));
    assert_eq!(st.code(), Some(1), "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["options"]["generation"], g1.as_str(), "the scan keeps the generation it loaded");
    assert!(v["files"].as_array().unwrap().iter().any(|f| f["findings"].to_string().contains("P3.Body.Marker")));
    eprintln!("compile overlapped the scan: {overlapped}");
    r.assert_consistent();

    // Serialization: while another holder owns the compile flock, compile/activate/rollback refuse.
    let lock = fs::OpenOptions::new().write(true).open(r.p("run/imvscan/locks/signatures.lock")).unwrap();
    rustix::fs::flock(lock.as_fd(), rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    for args in [&["signatures", "compile"][..], &["signatures", "activate", &g1], &["signatures", "rollback"]] {
        let (c, _, e) = r.raw(args, &[]);
        assert_ne!(c, 0, "{args:?} must refuse while the lock is held");
        assert!(e.contains("in progress"), "{args:?}: {e}");
    }
    drop(lock);
    let g3 = r.compile();
    assert_ne!(g3, g2);
    // Pinned scan of an older generation after further activations.
    let (c, v, e) = r.scan(&["--generation", &g1]);
    assert_eq!(c, 1, "{e}");
    assert_eq!(v["options"]["generation"], g1.as_str());
}

// ───────────────────────────── worker failure (G-01 class) ─────────────────────────────

#[test]
fn worker_failure_with_large_queue_exits_internal_at_any_worker_count() {
    if !cfg!(debug_assertions) {
        return;
    }
    let r = Root::new("g01x");
    setup(&r, 1500);
    r.compile();
    for w in ["1", "2", "4", "8", "16"] {
        let t0 = Instant::now();
        let a = r.scan_args(&["--workers", w]);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let child = r.cmd(&a, &[("IMVSCAN_FAULT", "worker")]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let (st, out, _) = wait(child, Duration::from_secs(60));
        assert_eq!(st.code(), Some(4), "workers={w}");
        assert!(out.is_empty(), "workers={w}: no report");
        assert!(t0.elapsed() < Duration::from_secs(60));
        assert!(r.rows().iter().all(|x| x.1 != "complete"), "workers={w}");
        assert!(r.reports().is_empty());
    }
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    // Worker panics are recorded as `failed` by the FailGuard (not `interrupted`).
    assert_eq!(r.counter("scans_failed_total"), 5);
    assert_eq!(r.counter("scans_interrupted_total"), 0);
    r.assert_consistent();
}

// ───────────────────────────── resource exhaustion ─────────────────────────────

#[test]
fn body_limit_is_partial_never_clean() {
    let r = Root::new("maxbody");
    r.w("etc/imvscan/rules.d/local.ndb", format!("P3.Body.Marker:0:*:{}\n", hex(MARKER)).as_bytes());
    // Marker beyond the body limit: the file cannot be fully inspected.
    let mut big = vec![b'.'; 8192];
    big.extend_from_slice(MARKER);
    r.w("tree/big.bin", &big);
    r.w("tree/small.txt", b"clean");
    r.compile();
    for _ in 0..2 {
        let (c, v, e) = r.scan(&["--max-body-size", "4096"]);
        assert_eq!(c, 2, "body limit → INCOMPLETE, never clean: {e} {v}");
        assert_eq!(v["result"], "INCOMPLETE");
        let f = v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with("big.bin")).unwrap().clone();
        assert_eq!(f["coverage"], "PARTIAL", "{f}");
        assert_ne!(f["verdict"], "NO_MATCH", "{f}");
    }
    // Partial results are never cached.
    let n: i64 = r.db().query_row("SELECT COUNT(*) FROM cache WHERE CAST(path AS TEXT) LIKE '%big.bin'", [], |x| x.get(0)).unwrap();
    assert_eq!(n, 0);
    assert_eq!(r.counter("scans_incomplete_total"), 2);
    assert_eq!(r.counter("scans_clean_total"), 0);
    r.assert_consistent();
}

#[test]
fn match_budget_exceeded_is_partial_never_clean() {
    let r = Root::new("budget");
    // Anchor "aaaa" hits at every position of an all-'a' file; each hit scans a 200-byte gap
    // for a 'b' that never comes: > 50M units of verification work → budget exceeded.
    r.w("rules/b.ndb", b"P3.Budget:0:*:61616161{0-200}62\n");
    r.w("tree/aaaa.bin", &vec![b'a'; 1 << 20]);
    let (c, o, e) = r.raw(&["scan", "--rules", r.p("rules").to_str().unwrap(), r.p("tree").to_str().unwrap()], &[]);
    let v: Value = serde_json::from_str(&o).unwrap_or(Value::Null);
    assert_eq!(c, 2, "match budget → INCOMPLETE: {e} {v}");
    assert_eq!(v["result"], "INCOMPLETE");
    let f = &v["files"][0];
    assert_eq!(f["coverage"], "PARTIAL", "{f}");
    assert_eq!(f["reasons"], serde_json::json!(["match_budget"]), "{f}");
}

#[test]
fn dense_part_hits_in_the_ordered_pass_are_partial_never_clean() {
    let r = Root::new("budget2");
    // Ten parts share the 2-byte anchor "ab"; the strong part comes last. The ordered pass
    // handles 10 hits per "ab" (> 20M in this file) and must report the bound, not a verdict.
    r.w("rules/d.ndb", format!("P3.Dense:0:*:{}*63646566676869\n", ["6162"; 10].join("*")).as_bytes());
    let mut body = b"ab".repeat(2_000_001);
    body.extend_from_slice(b"cdefghi");
    r.w("tree/dense.bin", &body);
    let (c, o, e) =
        r.raw(&["scan", "--max-body-size", "8388608", "--rules", r.p("rules").to_str().unwrap(), r.p("tree").to_str().unwrap()], &[]);
    let v: Value = serde_json::from_str(&o).unwrap_or(Value::Null);
    assert_eq!(c, 2, "ordered-pass bound → INCOMPLETE: {e} {v}");
    assert_eq!(v["result"], "INCOMPLETE");
    let f = &v["files"][0];
    assert_eq!(f["coverage"], "PARTIAL", "{f}");
    assert_eq!(f["reasons"], serde_json::json!(["match_budget"]), "{f}");
}

/// SEC-008: a file that the YARA rules could not finish is not "nothing found", now and in the next scan, and hides no
/// match of another rule.
#[test]
fn a_file_that_yara_did_not_finish_is_partial_never_clean_and_never_cached() {
    let r = Root::new("yara-stop");
    setup(&r, 1);
    fs::remove_file(r.p("tree/hit.bin")).unwrap();
    // Only for files of 64 bytes; it would run for hours.
    let slow = "rule Slow { condition: filesize == 64 and for all i in (0..1000000000000) : (uint8(i % 64) == 97) }\n";
    r.w("etc/imvscan/rules.d/slow.yar", slow.as_bytes());
    r.w("tree/slow.txt", &[b'a'; 64]);
    r.compile();
    let of = |v: &Value, name: &str| {
        v["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"].as_str().unwrap().ends_with(name))
            .unwrap_or_else(|| panic!("{v:#}"))
            .clone()
    };
    let unfinished = |v: &Value, key: &str| {
        let f = of(v, "slow.txt");
        assert_eq!((f["verdict"].as_str(), f["coverage"].as_str()), (Some("NOT_EVALUATED"), Some("PARTIAL")), "{f}");
        assert_eq!(v["counts"]["incomplete_by_reason"][key], 1, "{:#}", v["counts"]);
        assert_eq!(of(v, "f00000.txt")["verdict"], "NO_MATCH");
    };
    for _ in 0..2 {
        let (c, v, e) = r.scan(&["--yara-timeout", "1"]);
        assert_eq!((c, v["result"].as_str()), (2, Some("INCOMPLETE")), "{e} {v:#}");
        unfinished(&v, "yara_timeout");
    }
    r.w("tree/slow.txt", &[MARKER, &[b'a'; 64][MARKER.len()..]].concat());
    r.w("etc/imvscan/rules.d/slow.yar", slow.replace("== 97", "> 0").as_bytes());
    r.compile();
    let (c, v, e) = r.scan(&["--yara-timeout", "1"]);
    let f = of(&v, "slow.txt");
    assert_eq!((c, f["verdict"].as_str(), f["coverage"].as_str()), (1, Some("DETECTED"), Some("PARTIAL")), "{e} {f}");
    // Any other error of the engine (debug builds only).
    if cfg!(debug_assertions) {
        r.w("tree/slow.txt", b"short");
        for _ in 0..2 {
            let (c, v, e) = r.scan_env(&["--full"], &[("IMVSCAN_FAULT", "error:yara_scan")]);
            assert_eq!(
                (c, v["result"].as_str(), &v["counts"]["incomplete_by_reason"]["yara_error"]),
                (2, Some("INCOMPLETE"), &Value::from(2)),
                "{e} {v:#}"
            );
        }
        let (c, v, e) = r.scan(&[]);
        assert_eq!((c, v["counts"]["files_cache_hit"].as_u64()), (0, Some(0)), "a failed result was reused: {e} {v:#}");
    }
}

// ───────────────────────────── unwritable state ─────────────────────────────

fn is_root() -> bool {
    Command::new("id").arg("-u").output().map(|o| o.stdout.starts_with(b"0\n")).unwrap_or(false)
}

#[test]
fn unwritable_reports_or_db_directory_never_yields_complete() {
    use std::os::unix::fs::PermissionsExt;
    if is_root() {
        return; // permissions are not enforced for root
    }
    let r = Root::new("ro");
    setup(&r, 10);
    r.compile();
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    let before = r.rows();

    // Reports directory read-only: the report cannot be persisted → no completion record.
    // D2 (owner 2026-12-06): this tree has detections, so the result keeps precedence (exit 1,
    // delivered on stdout) and the persistence failure is reported separately on stderr.
    let rep = r.p("var/lib/imvscan/reports");
    fs::set_permissions(&rep, fs::Permissions::from_mode(0o500)).unwrap();
    let (c, v, e) = r.scan(&[]);
    fs::set_permissions(&rep, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(c, 1, "detection precedence: {e}");
    assert_eq!(v["result"], "DETECTED");
    assert!(e.contains("OPERATIONAL FAILURE"), "separate failure channel: {e}");
    let rows = r.rows();
    assert_eq!(rows.iter().filter(|x| x.1 == "complete").count(), 1, "{rows:?}");
    r.assert_consistent();

    // Database read-only (the database file is write-protected; an existing state directory
    // is never re-moded by `Db::open`): refused, never a result.
    let dbf = r.db_path();
    fs::set_permissions(&dbf, fs::Permissions::from_mode(0o400)).unwrap();
    let (c, v, e) = r.scan(&[]);
    fs::set_permissions(&dbf, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(c != 0 && c != 1 && c != 2, "read-only state must not produce a result: {c} {e}");
    assert_eq!(v, Value::Null);
    r.assert_consistent();
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    let after = r.rows();
    assert_eq!(after.iter().filter(|x| x.1 == "complete").count(), before.len() + 1);
    r.assert_consistent();
}

#[test]
fn file_size_limit_simulating_full_disk_never_yields_false_complete() {
    // No root, no tmpfs: RLIMIT_FSIZE with SIGXFSZ ignored makes every write past the limit
    // fail with EFBIG, like ENOSPC on a full disk (state DB, WAL, report and metrics files).
    let r = Root::new("fsize");
    setup(&r, 300);
    r.compile();
    let (c, _, e) = r.scan(&[]);
    assert_eq!(c, 1, "{e}");
    let complete_before = r.rows().iter().filter(|x| x.1 == "complete").count();
    let bin = env!("CARGO_BIN_EXE_imvscan");
    for blocks in ["1", "8", "64", "256", "4096"] {
        let tree = r.p("tree");
        let o = Command::new("sh")
            .arg("-c")
            .arg(format!("trap '' XFSZ; ulimit -f {blocks}; exec \"$0\" \"$@\""))
            .arg(bin)
            .args(["--root"])
            .arg(&r.0)
            .args(["scan", "--all", "--full"])
            .arg(&tree)
            .env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            // Coverage builds: a profile truncated by the size limit would corrupt the merge,
            // so the limited child writes its profile into the temporary root instead.
            .env_remove("LLVM_PROFILE_FILE")
            .current_dir(&r.0)
            .output()
            .unwrap();
        let c = o.status.code().unwrap_or(-1);
        let err = String::from_utf8_lossy(&o.stderr);
        let rows = r.rows();
        let complete = rows.iter().filter(|x| x.1 == "complete").count();
        eprintln!("fsize {blocks} blocks: exit {c}, complete records {complete}");
        if complete == complete_before {
            // No completion record: never a clean/incomplete result. A detection is still
            // reported (D2 precedence), but only with a separate OPERATIONAL FAILURE on stderr.
            assert!(c != 0 && c != 2, "no completion record, yet result exit code {c}: {err}");
            if c == 1 {
                assert!(err.contains("OPERATIONAL FAILURE"), "{err}");
            }
        }
        r.assert_consistent();
        if complete > complete_before {
            break; // the limit was large enough for this scan
        }
    }
}

#[test]
fn concurrent_scans_with_retention_pressure_stay_consistent() {
    // Retention deletes records while other scans commit: every run must still commit and
    // apply retention (no "not applied"/"not committed" notice), and the invariant must hold.
    let r = Root::new("retconc");
    setup(&r, 50);
    r.w("etc/imvscan/imvscan.toml", b"[state]\nmax_reports = 2\n[limits]\ncoordination = \"none\"\n");
    r.compile();
    let mut notices = Vec::new();
    for round in 0..8 {
        let kids: Vec<Child> = (0..3).map(|_| r.spawn_scan(&["--workers", "1"])).collect();
        for k in kids {
            let (st, _, e) = wait(k, Duration::from_secs(120));
            assert_eq!(st.code(), Some(1), "round {round}: {e}");
            notices.extend(e.lines().filter(|l| l.contains("not applied") || l.contains("not committed")).map(str::to_string));
        }
        r.assert_consistent();
    }
    assert!(notices.is_empty(), "state writes failed under concurrency: {notices:?}");
    assert_eq!(r.counter("scans_total"), 24);
    assert!(r.rows().len() <= 4, "retention bound (max_reports plus concurrently committed rows): {:?}", r.rows());
}
