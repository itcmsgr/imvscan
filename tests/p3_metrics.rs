// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: P3 metrics tests: snapshot ordering, outcome vs result, failed jobs, counter reconciliation, resets, families, labels and formats
// Implements: ADR-045, ADR-046
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — reconciliation, ordering and concurrency test design and implementation
// Assisted-by: Claude Code (Anthropic) — deterministic last-writer race test
// Assisted-by: Claude Code (Anthropic) — schema v4 migration assertions
// Assisted-by: Claude Code (Anthropic) — automatic v1 migration assertions
// =============================================================================
//! P3 metrics reconciliation and monitoring: snapshot ordering (deterministic and
//! concurrent), operational outcome vs security result, failed-job records, counter
//! reconciliation against canonical records, reset semantics, family coverage, bounded
//! labels and format compliance. Portable mode, synthetic data only.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use imvscan::metrics;
use imvscan::platform::paths::Paths;
use imvscan::state::Db;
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
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args);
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
    fn scan_env(&self, env: &[(&str, &str)]) -> (i32, Value, String) {
        let tree = self.p("tree");
        let (c, o, e) = self.raw(&["scan", "--all", tree.to_str().unwrap()], env);
        (c, serde_json::from_str(&o).unwrap_or(Value::Null), e)
    }
    fn scan(&self) -> (i32, Value, String) {
        self.scan_env(&[])
    }
    fn compile(&self) {
        let (c, v, e) = self.run(&["signatures", "compile"]);
        assert_eq!(c, 0, "compile: {e} {v}");
    }
    fn db_path(&self) -> PathBuf {
        self.p("var/lib/imvscan/db/state.sqlite")
    }
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.db_path()).unwrap()
    }
    fn paths(&self) -> Paths {
        Paths::resolve(Some(&self.0), false).unwrap()
    }
    fn prom(&self) -> String {
        fs::read_to_string(self.p("var/lib/imvscan/metrics/imvscan.prom")).unwrap()
    }
    fn statuses(&self) -> Vec<(String, Option<String>, Option<i64>)> {
        let db = self.db();
        let mut s = db.prepare("SELECT status, failure_reason, exit_code FROM scans ORDER BY started_unix, id").unwrap();
        s.query_map([], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?))).unwrap().map(|x| x.unwrap()).collect()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn md5hex(d: &[u8]) -> String {
    use md5::{Digest, Md5};
    hex(&Md5::digest(d))
}

const BODY_MARKER: &[u8] = b"IMVSCAN-P3-METRICS-MARKER";

fn setup(r: &Root) {
    r.w("etc/imvscan/rules.d/local.ndb", format!("P3.Body.Marker:0:*:{}\n", hex(BODY_MARKER)).as_bytes());
    r.w("tree/a/clean1.txt", b"nothing to see here");
    r.w("tree/a/clean2.txt", b"also clean content");
    r.w("tree/b/body.bin", &[b"prefix ".as_slice(), BODY_MARKER, b" suffix"].concat());
    r.w("tree/b/hashme.bin", b"exact content for a later hash rule");
}

/// Prometheus text → series id → value.
fn samples(text: &str) -> BTreeMap<String, f64> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.rsplit_once(' ').unwrap();
            (k.to_string(), v.parse().unwrap())
        })
        .collect()
}

fn counter_series(text: &str) -> BTreeMap<String, f64> {
    let counters: Vec<&str> = metrics::REGISTRY.iter().filter(|d| d.kind == metrics::Kind::Counter).map(|d| d.name).collect();
    samples(text).into_iter().filter(|(k, _)| counters.contains(&k.split('{').next().unwrap())).collect()
}

fn not_root(r: &Root) -> bool {
    let probe = r.w("probe", b"x");
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read(&probe).is_ok();
    fs::remove_file(&probe).unwrap();
    !readable
}

// ---------------------------------------------------------------------------------------------
// 1. Snapshot ordering
// ---------------------------------------------------------------------------------------------

#[test]
fn stale_snapshot_is_skipped_and_recorded_never_published_over_newer() {
    let r = Root::new("stale");
    setup(&r);
    r.compile();
    r.scan();
    let p = r.paths();
    let cfg = imvscan::config::Config::default().metrics;
    // (a) Build a snapshot of the current state, but do not publish it yet.
    let stale = {
        let db = Db::open_read(&p.db_file()).unwrap();
        metrics::build(&p, Some(&db), &imvscan::state::now())
    };
    // (b) A newer state is committed and published by another process.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let (c, _, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    let newer_prom = r.prom();
    let newer_state = metrics::read_publish_state(&p).unwrap();
    assert!(newer_state.state_sequence > stale.state_sequence, "{} vs {}", newer_state.state_sequence, stale.state_sequence);
    // (c) The stale snapshot now tries to publish: skipped, recorded, nothing replaced.
    let res = metrics::publish(&p, &cfg, &stale).unwrap();
    assert_eq!(
        res,
        metrics::Published::SkippedStale {
            state_sequence: stale.state_sequence,
            published_sequence: newer_state.state_sequence,
            published_at: newer_state.generated_at.clone(),
        }
    );
    assert_eq!(r.prom(), newer_prom, "a stale snapshot replaced a newer one");
    let st = metrics::read_publish_state(&p).unwrap();
    assert_eq!((st.state_sequence, st.skipped_stale), (newer_state.state_sequence, 1));
    assert_eq!(st.last_skipped.as_ref().unwrap()["state_sequence"], stale.state_sequence);
    assert!(samples(&newer_prom)["imvscan_scans_completed_total{result=\"detected\"}"] == 2.0);
    // Same state, earlier build time: the snapshot timestamp must not move backwards either.
    let mut same_older = metrics::build(&p, Some(&Db::open_read(&p.db_file()).unwrap()), "2000-01-01T00:00:00.000Z");
    assert_eq!(same_older.state_sequence, st.state_sequence);
    assert!(matches!(metrics::publish(&p, &cfg, &same_older).unwrap(), metrics::Published::SkippedStale { .. }));
    // A fresh snapshot of the same (newest) state is published.
    same_older.generated_at = imvscan::state::now();
    assert!(matches!(metrics::publish(&p, &cfg, &same_older).unwrap(), metrics::Published::Written { .. }));
    let (c, v, _) = r.run(&["metrics", "publish"]);
    assert_eq!((c, v["published"].clone()), (0, Value::Bool(true)), "{v}");
}

#[test]
fn concurrent_publishers_and_scans_end_on_the_newest_state() {
    for round in 0..3 {
        concurrent_round(round);
    }
}

fn concurrent_round(round: u32) {
    let r = Root::new(&format!("conc{round}"));
    setup(&r);
    // The test needs scans side by side; the default is one at a time.
    r.w("etc/imvscan/imvscan.toml", b"[limits]\ncoordination = \"none\"\n");
    r.compile();
    r.scan();
    let root = r.0.to_path_buf();
    let mut hs = Vec::new();
    for t in 0..8 {
        let root = root.clone();
        hs.push(std::thread::spawn(move || {
            for i in 0..4 {
                let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
                c.env("IMVSCAN_TEST", "1").env("IMVSCAN_TEST_CLOCK_AHEAD", "3600").env_remove("IMVSCAN_FAULT").arg("--root").arg(&root);
                if t < 2 && i < 3 {
                    c.args(["scan", "--all"]).arg(root.join("tree"));
                } else {
                    c.args(["metrics", "publish"]);
                }
                let o = c.output().unwrap();
                assert!(matches!(o.status.code(), Some(0 | 1)), "{:?} {}", o.status, String::from_utf8_lossy(&o.stderr));
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    // Tail: a publisher builds its snapshot, then pauses (1.5 s) before publishing; a scan
    // commits and publishes a newer state meanwhile. Without the ordering guard the late
    // publisher would leave the older state as the final file.
    let late = Command::new(env!("CARGO_BIN_EXE_imvscan"))
        .env("IMVSCAN_TEST", "1")
        .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
        .env("IMVSCAN_FAULT", "delay:metrics_before_publish")
        .arg("--root")
        .arg(&root)
        .args(["metrics", "publish"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let (c, _, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    let o = late.wait_with_output().unwrap();
    assert!(o.status.success());
    let late_out: Value = serde_json::from_slice(&o.stdout).unwrap();
    eprintln!("round {round}: late publisher outcome {}", late_out["outcome"]);
    let p = r.paths();
    let seq: i64 = r.db().query_row("SELECT value FROM meta WHERE key = 'state_seq'", [], |x| x.get(0)).unwrap();
    let st = metrics::read_publish_state(&p).unwrap();
    assert_eq!(st.state_sequence, seq, "published high-water mark is the final database state");
    let json: Value = serde_json::from_str(&fs::read_to_string(p.metrics.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(json["state_sequence"], seq);
    // The published file equals a fresh rendering of the final state (except its timestamp).
    let fresh = metrics::to_prometheus(&metrics::build(&p, Some(&Db::open_read(&p.db_file()).unwrap()), &imvscan::state::now()));
    let strip = |t: &str| t.lines().filter(|l| !l.starts_with("imvscan_metrics_snapshot_timestamp_seconds")).collect::<Vec<_>>().join("\n");
    assert_eq!(strip(&r.prom()), strip(&fresh));
    assert_eq!(samples(&r.prom())["imvscan_scan_jobs_total{outcome=\"completed\"}"], 8.0);
    let leftovers: Vec<_> =
        fs::read_dir(&p.metrics).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".tmp-")).collect();
    assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
}

/// Root cause of the intermittent "unable to open database file" in the concurrency test
/// above: a read-only open (`metrics publish`) finds the write-ahead log and its index
/// present and chooses the read-only-index mode; before its first read, the last writer
/// closes, checkpoints and deletes both; the read then cannot map the index and fails.
/// The debug-only fault point pauses the reader exactly in that window, so the interleaving
/// happens every time. The reader must notice the changed layout and read the database at
/// rest instead.
#[test]
fn read_only_open_survives_the_last_writer_closing() {
    if !cfg!(debug_assertions) {
        return; // fault injection (IMVSCAN_FAULT) is compiled out of release builds
    }
    let r = Root::new("lastwriter");
    setup(&r);
    r.compile();
    assert_eq!(r.scan().0, 1);
    let (wal, shm) = (r.p("var/lib/imvscan/db/state.sqlite-wal"), r.p("var/lib/imvscan/db/state.sqlite-shm"));
    // A live writer with committed frames in its log.
    let w = r.db();
    w.execute("INSERT INTO audit(ts, uid, action, detail) VALUES ('2026-12-20T00:00:00.000Z', 0, 'test', '{}')", []).unwrap();
    assert!(fs::metadata(&wal).unwrap().len() > 0 && shm.exists(), "precondition: a non-empty log and its index");
    let reader = Command::new(env!("CARGO_BIN_EXE_imvscan"))
        .env("IMVSCAN_TEST", "1")
        .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
        .env("IMVSCAN_FAULT", "delay:state_open_snapshot")
        .arg("--root")
        .arg(&r.0)
        .args(["metrics", "publish"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The reader has checked the layout and pauses (1.5 s); the last writer closes meanwhile.
    std::thread::sleep(std::time::Duration::from_millis(1000));
    drop(w);
    assert!(!wal.exists() && !shm.exists(), "precondition: the last writer removed the log and its index");
    let o = reader.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let seq: i64 = r.db().query_row("SELECT value FROM meta WHERE key = 'state_seq'", [], |x| x.get(0)).unwrap();
    assert_eq!(v["state_sequence"], seq, "the snapshot reads the final committed state");
}

// ---------------------------------------------------------------------------------------------
// 2. Detection vs failure
// ---------------------------------------------------------------------------------------------

#[test]
fn failed_jobs_are_operational_failures_and_detections_are_findings() {
    if !cfg!(debug_assertions) {
        return; // fault injection (IMVSCAN_FAULT) is compiled out of release builds
    }
    let r = Root::new("fail");
    setup(&r);
    r.compile();
    // A detection: security finding, no failure metric.
    let (c, _, _) = r.scan();
    assert_eq!(c, 1);
    let s = samples(&r.prom());
    assert_eq!(s["imvscan_scans_completed_total{result=\"detected\"}"], 1.0);
    assert_eq!(s["imvscan_scan_jobs_total{outcome=\"completed\"}"], 1.0);
    assert_eq!(s["imvscan_scan_jobs_total{outcome=\"failed\"}"], 0.0);
    assert_eq!(s["imvscan_last_scan_job_failed"], 0.0);
    assert_eq!(s["imvscan_last_scan_complete"], 1.0, "a detection is a completed job with complete coverage");
    let (c, v, _) = r.run(&["report", "health", "--json"]);
    assert_eq!(c, 0, "a detection is not an operational failure: {v}");
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["security_status"], "findings");
    assert!(v["checks"].as_array().unwrap().iter().any(|c| c["check"] == "security_findings" && c["category"] == "security"));

    // Internal failure after the job began (panic): `failed`, reason, exit 4; report withdrawn.
    let (c, _, e) = r.scan_env(&[("IMVSCAN_FAULT", "before_commit")]);
    assert_eq!(c, 4, "{e}");
    let rows = r.statuses();
    assert_eq!(rows[1].0, "failed");
    assert!(rows[1].1.as_deref().unwrap().starts_with("internal: injected fault at before_commit"), "{rows:?}");
    assert_eq!(rows[1].2, Some(4));
    assert_eq!(fs::read_dir(r.p("var/lib/imvscan/reports")).unwrap().count(), 1, "failed job's report withdrawn");
    let s = samples(&r.prom());
    assert_eq!(s["imvscan_scan_jobs_total{outcome=\"failed\"}"], 1.0);
    assert_eq!(s["imvscan_last_scan_job_failed"], 1.0);
    assert_eq!(s["imvscan_last_scan_complete"], 0.0);
    assert_eq!(s["imvscan_scans_completed_total{result=\"detected\"}"], 1.0, "a failure is never a result");
    let (c, v, _) = r.run(&["report", "health", "--json"]);
    assert_eq!((c, v["status"].clone()), (3, Value::from("fail")), "{v}");
    assert!(v["checks"].as_array().unwrap().iter().any(|c| c["check"] == "last_scan" && c["level"] == "fail"), "{v}");

    // Operational I/O failure after the job began (report cannot be persisted): `failed` with
    // exit code 4 recorded (D2). This tree has a detection, so the run itself keeps exit 1
    // (detection precedence) and reports the failure separately on stderr.
    if not_root(&r) {
        let reports = r.p("var/lib/imvscan/reports");
        fs::set_permissions(&reports, fs::Permissions::from_mode(0o500)).unwrap();
        let (c, _, e) = r.scan();
        fs::set_permissions(&reports, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(c, 1, "{e}");
        assert!(e.contains("OPERATIONAL FAILURE: cannot persist report"), "{e}");
        let rows = r.statuses();
        assert_eq!(rows[2].0, "failed");
        assert!(rows[2].1.as_deref().unwrap().starts_with("internal: cannot persist report"), "{rows:?}");
        assert_eq!(rows[2].2, Some(4));
        assert_eq!(samples(&r.prom())["imvscan_scan_jobs_total{outcome=\"failed\"}"], 2.0);
    }

    // A later detection: last job no longer failed; the failure stays counted; no new failure.
    let failed_before = samples(&r.prom())["imvscan_scan_jobs_total{outcome=\"failed\"}"];
    let (c, _, _) = r.scan();
    assert_eq!(c, 1);
    let s = samples(&r.prom());
    assert_eq!(s["imvscan_last_scan_job_failed"], 0.0);
    assert_eq!(s["imvscan_scan_jobs_total{outcome=\"failed\"}"], failed_before, "a detection never increments a failure metric");
    assert_eq!(s["imvscan_scans_completed_total{result=\"detected\"}"], 2.0);
    let (_, v, _) = r.run(&["stats", "--json"]);
    assert_eq!(v["jobs"]["failed"], failed_before as i64);
    assert_eq!(v["security_results"]["detected"], 2);
    let (_, v, _) = r.run(&["report", "health", "--json"]);
    assert_ne!(v["status"], "fail", "{v}");
    assert!(v["checks"].as_array().unwrap().iter().any(|c| c["check"] == "failed_scans" && c["level"] == "info"), "{v}");
}

#[test]
fn killed_job_is_interrupted_not_failed() {
    if !cfg!(debug_assertions) {
        return; // fault injection (IMVSCAN_FAULT) is compiled out of release builds
    }
    let r = Root::new("kill");
    setup(&r);
    r.compile();
    let (c, _, _) = r.scan_env(&[("IMVSCAN_FAULT", "kill:after_scan")]);
    assert_eq!(c, -1);
    assert_eq!(r.statuses()[0].0, "running");
    r.scan();
    let rows = r.statuses();
    assert_eq!((rows[0].0.as_str(), rows[1].0.as_str()), ("interrupted", "complete"));
    let s = samples(&r.prom());
    assert_eq!(s["imvscan_scan_jobs_total{outcome=\"interrupted\"}"], 1.0);
    assert_eq!(s["imvscan_scans_interrupted_total"], 1.0);
    assert_eq!(s["imvscan_scan_jobs_total{outcome=\"failed\"}"], 0.0);
}

// ---------------------------------------------------------------------------------------------
// 3. Reconciliation, reset, freshness
// ---------------------------------------------------------------------------------------------

#[derive(Default, Debug, Clone, PartialEq)]
struct Expect {
    clean: f64,
    detected: f64,
    incomplete: f64,
    interrupted: f64,
    failed: f64,
    files_scanned: f64,
    cache_hit: f64,
    hash_reeval: f64,
    files_incomplete: f64,
    files_detected: f64,
    findings: f64,
    bytes_read: f64,
}

impl Expect {
    /// Add one completed scan from its canonical report (the scan's own JSON output).
    fn add(&mut self, v: &Value) {
        match v["result"].as_str().unwrap() {
            "COMPLETE_NO_MATCH" => self.clean += 1.0,
            "DETECTED" => self.detected += 1.0,
            "INCOMPLETE" => self.incomplete += 1.0,
            x => panic!("unexpected result {x}"),
        }
        let c = &v["counts"];
        let f = |k: &str| c[k].as_f64().unwrap();
        self.files_scanned += f("files_scanned");
        self.cache_hit += f("files_cache_hit");
        self.hash_reeval += f("files_hash_reevaluated");
        self.files_incomplete += f("files_incomplete");
        self.files_detected += f("files_detected");
        self.findings += f("findings");
        self.bytes_read += v["metrics"]["bytes_read"].as_f64().unwrap();
    }
    fn check(&self, prom: &str, step: &str) {
        let s = samples(prom);
        let g = |k: &str| *s.get(k).unwrap_or_else(|| panic!("{step}: {k} missing"));
        let completed = self.clean + self.detected + self.incomplete;
        for (k, want) in [
            ("imvscan_scans_completed_total{result=\"clean\"}", self.clean),
            ("imvscan_scans_completed_total{result=\"detected\"}", self.detected),
            ("imvscan_scans_completed_total{result=\"incomplete\"}", self.incomplete),
            ("imvscan_scan_jobs_total{outcome=\"completed\"}", completed),
            ("imvscan_scan_jobs_total{outcome=\"interrupted\"}", self.interrupted),
            ("imvscan_scan_jobs_total{outcome=\"failed\"}", self.failed),
            ("imvscan_scans_interrupted_total", self.interrupted),
            ("imvscan_files_scanned_total", self.files_scanned),
            ("imvscan_files_cache_hit_total", self.cache_hit),
            ("imvscan_files_hash_reevaluated_total", self.hash_reeval),
            ("imvscan_files_incomplete_total", self.files_incomplete),
            ("imvscan_files_detected_total", self.files_detected),
            ("imvscan_findings_total", self.findings),
            ("imvscan_read_bytes_total", self.bytes_read),
        ] {
            assert_eq!(g(k), want, "{step}: {k}");
        }
    }
}

#[test]
fn counters_reconcile_with_canonical_records_across_retention() {
    if !cfg!(debug_assertions) {
        return; // fault injection (IMVSCAN_FAULT) is compiled out of release builds
    }
    let r = Root::new("recon");
    setup(&r);
    r.w("etc/imvscan/imvscan.toml", b"schema_version = 1\n[state]\nmax_reports = 3\n");
    r.compile();
    let mut exp = Expect::default();
    let mut prev: BTreeMap<String, f64> = BTreeMap::new();
    let can_incomplete = not_root(&r);
    let mut step = |r: &Root, exp: &mut Expect, name: &str, env: &[(&str, &str)], completed: bool| {
        let (c, v, e) = r.scan_env(env);
        if completed {
            assert!(matches!(c, 0..=2), "{name}: exit {c}: {e}");
            exp.add(&v);
        }
        if env.is_empty() || completed {
            let prom = r.prom();
            exp.check(&prom, name);
            // Counters never decrease (retention prunes records, never counters).
            let now = counter_series(&prom);
            for (k, v) in &prev {
                assert!(now.get(k).copied().unwrap_or(0.0) >= *v, "{name}: counter {k} decreased");
            }
            prev = now;
            // Window figures follow the (retained) records.
            let (_, st, _) = r.run(&["stats", "--json", "--days", "3650"]);
            let db = r.db();
            let q = |sql: &str| -> i64 { db.query_row(sql, [], |x| x.get(0)).unwrap() };
            assert_eq!(st["scans"]["total"], q("SELECT COUNT(*) FROM scans"), "{name}");
            assert_eq!(st["jobs"]["failed"], q("SELECT COUNT(*) FROM scans WHERE status = 'failed'"), "{name}");
            assert_eq!(st["jobs"]["interrupted"], q("SELECT COUNT(*) FROM scans WHERE status = 'interrupted'"), "{name}");
            assert_eq!(
                st["files"]["cache_hit"],
                q("SELECT COALESCE(SUM(files_cache_hit), 0) FROM scans WHERE status = 'complete'"),
                "{name}"
            );
            assert!(q("SELECT COUNT(*) FROM scans") <= 4, "{name}: retention bounds the records (3 + the running one)");
        }
    };
    step(&r, &mut exp, "detected", &[], true);
    step(&r, &mut exp, "cache-hits", &[], true);
    assert!(exp.cache_hit >= 4.0);
    // Hash-only rule change → cached files re-evaluated from stored digests.
    let target = fs::read(r.p("tree/b/hashme.bin")).unwrap();
    r.w("etc/imvscan/rules.d/local.hdb", format!("{}:{}:P3.Hash.Target\n", md5hex(&target), target.len()).as_bytes());
    r.compile();
    step(&r, &mut exp, "hash-reeval", &[], true);
    assert!(exp.hash_reeval > 0.0);
    // Clean: remove the matching files.
    fs::remove_file(r.p("tree/b/body.bin")).unwrap();
    fs::remove_file(r.p("tree/b/hashme.bin")).unwrap();
    step(&r, &mut exp, "clean", &[], true);
    assert_eq!(exp.clean, 1.0);
    if can_incomplete {
        let f = r.p("tree/a/clean1.txt");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
        step(&r, &mut exp, "incomplete", &[], true);
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(exp.incomplete, 1.0);
    }
    // Interrupted: killed; counted when recovered by the next job.
    step(&r, &mut exp, "kill", &[("IMVSCAN_FAULT", "kill:after_scan")], false);
    exp.interrupted += 1.0;
    // Failed: internal error after the job began (recovers the interrupted one first).
    step(&r, &mut exp, "failed", &[("IMVSCAN_FAULT", "before_commit")], false);
    exp.failed += 1.0;
    exp.check(&r.prom(), "failed");
    step(&r, &mut exp, "clean-again", &[], true);
    let n: i64 = r.db().query_row("SELECT COUNT(*) FROM scans", [], |x| x.get(0)).unwrap();
    assert_eq!(n, 3, "retention pruned the records while counters kept every job");
    let (c, v, _) = r.run(&["metrics", "validate"]);
    assert_eq!(c, 0, "{v}");
}

#[test]
fn counters_reset_only_on_reinitialisation_and_the_reset_is_detectable() {
    let r = Root::new("reset");
    setup(&r);
    r.compile();
    r.scan();
    r.scan();
    let s1 = samples(&r.prom());
    let created1 = s1["imvscan_state_database_created_timestamp_seconds"];
    assert!(created1 > 1.7e9);
    assert!(s1["imvscan_metrics_snapshot_timestamp_seconds"] >= created1);
    // Non-resetting operations: migrate (no-op), integrity check, publish, generation change.
    for args in [&["db", "migrate"][..], &["db", "check"], &["db", "check", "--record"], &["metrics", "publish"]] {
        let (c, v, e) = r.run(args);
        assert_eq!(c, 0, "{args:?}: {e} {v}");
    }
    r.compile();
    let s2 = samples(&r.prom());
    assert_eq!(s2["imvscan_state_database_created_timestamp_seconds"], created1);
    assert_eq!(counter_series(&r.prom()), counter_series(&metrics::to_prometheus(&rebuild(&r))));
    assert_eq!(s2["imvscan_scans_completed_total{result=\"detected\"}"], 2.0);
    // Re-initialisation (database removed): counters restart; the creation time moves on.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    for ext in ["sqlite", "sqlite-wal", "sqlite-shm"] {
        let _ = fs::remove_file(r.db_path().with_extension(ext));
    }
    r.scan();
    let s3 = samples(&r.prom());
    assert_eq!(s3["imvscan_scans_completed_total{result=\"detected\"}"], 1.0, "reset after re-initialisation");
    assert!(s3["imvscan_state_database_created_timestamp_seconds"] > created1, "reset is detectable");
    // Freshness: the high-water mark still orders by state, but a re-initialised database
    // restarts the sequence — publication of the new database's state must not be blocked.
    assert!(s3["imvscan_metrics_snapshot_timestamp_seconds"] >= s2["imvscan_metrics_snapshot_timestamp_seconds"]);
}

fn rebuild(r: &Root) -> metrics::Snapshot {
    let p = r.paths();
    metrics::build(&p, Some(&Db::open_read(&p.db_file()).unwrap()), &imvscan::state::now())
}

// ---------------------------------------------------------------------------------------------
// 4. Format compliance, family coverage, bounded labels
// ---------------------------------------------------------------------------------------------

#[test]
fn every_family_is_published_with_bounded_labels_and_valid_formats() {
    let r = Root::new("fam");
    setup(&r);
    r.compile();
    r.scan();
    r.scan_env(&[("IMVSCAN_FAULT", "before_commit")]);
    r.scan();
    let (c, _, _) = r.run(&["db", "check", "--record"]);
    assert_eq!(c, 0);
    let p = r.paths();
    let snap = rebuild(&r);
    // Defined conditions: state database, ≥1 completed and ≥1 failed job, active generation,
    // a recorded integrity check, Linux /proc (peak memory). Every registry family appears.
    let have: Vec<&str> = snap.families.iter().map(|f| f.def.name).collect();
    let missing: Vec<&str> = metrics::REGISTRY.iter().map(|d| d.name).filter(|n| !have.contains(n)).collect();
    assert!(missing.is_empty(), "families missing from the snapshot: {missing:?}");
    assert_eq!(have.len(), metrics::REGISTRY.len());
    // Bounded labels: declared keys only, values from fixed sets / the provider registry.
    let reg = imvscan::feeds::Registry::load(&p).unwrap();
    let mut providers: Vec<&str> = reg.defs.keys().map(String::as_str).collect();
    providers.push(imvscan::feeds::LOCAL);
    assert_eq!(metrics::validate_labels(&snap, &providers), Vec::<String>::new());
    let series = snap.families.iter().map(|f| f.samples.len()).sum::<usize>();
    // Per family: 1 series, plus result (3) / outcome (3) / provider / reason (fixed set) labels.
    let per_reason = 3 * (metrics::REASON_VALUES.len() - 1);
    assert!(series <= metrics::REGISTRY.len() + 2 + 2 + 3 * providers.len() + per_reason, "series count bounded: {series}");
    // Formats: internal Prometheus check, strict OpenMetrics check, JSON round trip.
    assert_eq!(metrics::validate_prometheus(&r.prom()), Vec::<String>::new());
    let (_, om, _) = r.raw(&["metrics", "show", "--format", "openmetrics"], &[]);
    assert_eq!(metrics::validate_openmetrics(&om), Vec::<String>::new(), "{om}");
    let (_, js, _) = r.raw(&["metrics", "show", "--format", "json"], &[]);
    let js: Value = serde_json::from_str(&js).unwrap();
    assert_eq!(js["schema_version"], metrics::METRICS_SCHEMA_VERSION);
    assert_eq!(js["families"].as_array().unwrap().len(), metrics::REGISTRY.len());
    let (c, v, _) = r.run(&["metrics", "validate"]);
    assert_eq!(c, 0, "{v}");
    // Optional external check: IMVSCAN_PROMTOOL=/path/to/promtool (checksum-verified release).
    // `promtool check metrics` lints the Prometheus text format only (it reads OpenMetrics
    // counter families without `_total` as HELP-less), so OpenMetrics stays with the strict
    // internal validator above.
    if let Ok(pt) = std::env::var("IMVSCAN_PROMTOOL") {
        for (name, text) in [("prom", r.prom()), ("show", r.raw(&["metrics", "show"], &[]).1)] {
            let mut child = Command::new(&pt)
                .args(["check", "metrics"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(child.stdin.as_mut().unwrap(), text.as_bytes()).unwrap();
            let o = child.wait_with_output().unwrap();
            let out = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            assert!(o.status.success() && out.trim().is_empty(), "promtool check metrics ({name}): {out}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Schema v1 → current (automatic migration by the first writing command)
// ---------------------------------------------------------------------------------------------

#[test]
fn schema_v1_database_is_migrated_by_the_first_scan_and_keeps_its_records() {
    let r = Root::new("v1");
    setup(&r);
    r.compile();
    fs::create_dir_all(r.db_path().parent().unwrap()).unwrap();
    {
        // A database exactly as a v1 build created it, with one completed scan.
        let db = r.db();
        db.execute_batch(imvscan::state::MIGRATIONS[0]).unwrap();
        db.pragma_update(None, "user_version", 1).unwrap();
        db.execute(
            "INSERT INTO audit(ts, uid, action, detail) VALUES ('2026-12-01T10:00:00.000Z', 0, 'db_migrate', '{\"from\":0,\"to\":1}')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO scans(id, started_at, started_unix, completed_at, completed_unix, status, pid, boot_id, mode, roots, result) \
             VALUES ('SCAN-1-1', '2026-12-01T10:01:00.000Z', 1796119260, '2026-12-01T10:02:00.000Z', 1796119320, 'complete', 1, 'b', 'portable', '[]', 'DETECTED')",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO counters(name, value) VALUES ('scans_total', 1), ('scans_detected_total', 1)", []).unwrap();
    }
    // Read-only commands do not migrate: the snapshot says a migration is pending.
    let (c, o, e) = r.raw(&["metrics", "show"], &[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(samples(&o)["imvscan_state_migration_pending"], 1.0);
    let v: i64 = r.db().pragma_query_value(None, "user_version", |x| x.get(0)).unwrap();
    assert_eq!(v, 1);
    // The first writing command migrates it automatically (after a backup), then scans.
    let (c, _, e) = r.scan();
    assert_eq!(c, 1, "{e}");
    assert!(e.contains(&format!("migrated from schema v1 to v{}", imvscan::state::DB_SCHEMA_VERSION)), "{e}");
    let (c, v, e) = r.run(&["db", "migrate"]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(v["migrated"], false);
    assert_eq!(v["info"]["schema_version"], imvscan::state::DB_SCHEMA_VERSION);
    let row: (String, Option<String>) =
        r.db().query_row("SELECT status, failure_reason FROM scans WHERE id = 'SCAN-1-1'", [], |x| Ok((x.get(0)?, x.get(1)?))).unwrap();
    assert_eq!(row, ("complete".into(), None));
    let created: i64 = r.db().query_row("SELECT value FROM meta WHERE key = 'created_unix'", [], |x| x.get(0)).unwrap();
    assert_eq!(created, 1_796_119_200, "creation time preserved from the first audit record");
    let s = samples(&r.prom());
    assert_eq!(s["imvscan_scans_completed_total{result=\"detected\"}"], 2.0, "v1 counters carried over");
    assert_eq!(s["imvscan_state_database_created_timestamp_seconds"], 1_796_119_200.0);
    // v4 columns: NULL for the record written before (never a comparison baseline), set by a new scan.
    let (old, new): (Option<String>, Option<String>) = r
        .db()
        .query_row(
            "SELECT (SELECT incomplete_by_reason FROM scans WHERE id = 'SCAN-1-1'), \
             (SELECT incomplete_by_reason FROM scans WHERE id != 'SCAN-1-1' AND status = 'complete')",
            [],
            |x| Ok((x.get(0)?, x.get(1)?)),
        )
        .unwrap();
    assert_eq!(old, None);
    assert!(new.as_deref().is_some_and(|j| j.contains("\"size_limit\":0")), "{new:?}");
    // The new status is accepted by the migrated CHECK constraint; unknown ones still are not.
    assert!(r.db().execute("UPDATE scans SET status = 'bogus' WHERE id = 'SCAN-1-1'", []).is_err());
}

/// A time that cannot be read is unknown: it has no sample, and nothing shows it as 1970 or as "now".
#[test]
fn a_time_that_cannot_be_read_has_no_sample() {
    let r = Root::new("notime");
    setup(&r);
    r.compile();
    r.scan();
    const TIMES: [&str; 3] =
        ["imvscan_last_scan_timestamp_seconds", "imvscan_last_scan_duration_seconds", "imvscan_signatures_generation_timestamp_seconds"];
    let shown = |r: &Root| samples(&r.raw(&["metrics", "show"], &[]).1);
    let s = shown(&r);
    for n in TIMES.iter().chain(&["imvscan_metrics_snapshot_timestamp_seconds"]) {
        assert!(s[*n] > 0.0, "{n}: {s:?}");
    }
    // A local notation, as a program that depends on the locale would write it.
    r.db().execute("UPDATE scans SET completed_at = '23.12.2026 21:07', wall_ms = NULL", []).unwrap();
    let m = r.p("var/lib/imvscan/signatures/generations/000001/manifest.json");
    let mut v: Value = serde_json::from_str(&fs::read_to_string(&m).unwrap()).unwrap();
    v["created_at"] = "23.12.2026".into();
    fs::set_permissions(&m, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
    fs::write(&m, v.to_string()).unwrap();
    let s = shown(&r);
    for n in TIMES {
        assert!(!s.contains_key(n), "{n} is {:?}", s.get(n));
    }
    assert_eq!(s["imvscan_last_scan_files_detected"], 1.0, "what is known stays");
    let snapshot = imvscan::metrics::build(&r.paths(), None, "not a time");
    assert!(snapshot.families.iter().all(|f| f.def.name != "imvscan_metrics_snapshot_timestamp_seconds"));
    let (_, o, _) = r.raw(&["doctor"], &[]);
    assert!(o.contains("age not known, the recorded completion time cannot be read"), "{o}");
    let (_, o, _) = r.raw(&["status"], &[]);
    assert!(!o.contains("1970") && !o.contains("days ago)"), "{o}");
    // A completion after the present time of this clock has no age.
    r.db().execute("UPDATE scans SET completed_at = '2999-01-01T00:00:00.000Z'", []).unwrap();
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(86_400);
    fs::File::options().write(true).open(r.p("var/lib/imvscan/metrics/snapshot.json")).unwrap().set_modified(later).unwrap();
    let (_, o, _) = r.raw(&["doctor"], &[]);
    assert!(o.contains("before the completion time") && o.contains("before the publication time") && !o.contains(" s ago"), "{o}");
}
