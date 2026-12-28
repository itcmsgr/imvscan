// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Results that leave memory during the scan: same report, findings that survive a killed scan, cache rows in batches
// Implements: ADR-021, ADR-072, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests with synthetic files
// =============================================================================
//! A scan keeps in memory only the results that its report can name. Synthetic harmless files in a
//! portable root.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const MARK: &str = "results-marker-51c2";

/// The harmless EICAR test file, not in one piece here.
fn eicar() -> Vec<u8> {
    [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat().into_bytes()
}

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = Root(PrivateDir::new(tag));
        let hex: String = MARK.bytes().map(|x| format!("{x:02x}")).collect();
        r.w("etc/imvscan/rules.d/local.ndb", format!("Test.Marker:0:*:{hex}\n").as_bytes());
        assert_eq!(r.run(&["signatures", "compile"], &[]).0, 0);
        r
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> (i32, Vec<u8>, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .envs(env.iter().copied())
            .arg("--root")
            .arg(&*self.0)
            .args(args);
        let o = c.output().unwrap();
        (o.status.code().unwrap_or(-1), o.stdout, String::from_utf8_lossy(&o.stderr).into_owned())
    }
    fn scan(&self, args: &[&str]) -> (i32, Value) {
        let tree = self.0.join("tree");
        let (code, out, err) = self.run(&[&["scan", "--format", "json"], args, &[tree.to_str().unwrap()]].concat(), &[]);
        (code, serde_json::from_slice(&out).unwrap_or_else(|_| panic!("no report: {err}")))
    }
    /// Files of every kind: nothing to say, a rule match, suspicious code, a PHP finding for information, an
    /// observation, a test file, too large, not unpacked, a link, a name that is not UTF-8.
    fn mixed(&self) {
        use std::os::unix::ffi::OsStrExt;
        for i in 0..150 {
            self.w(&format!("tree/s/plain/{i:03}.php"), format!("<?php echo {i};").as_bytes());
            self.w(&format!("tree/s/pack/{i:03}.gz"), &[&[0x1f, 0x8b, 8, 0][..], format!("{i}").as_bytes()].concat());
            std::os::unix::fs::symlink("nowhere", self.0.join(format!("tree/s/plain/l{i:03}"))).unwrap();
        }
        self.w("tree/s/plain/text.txt", b"text");
        self.w("tree/s/plain/large.txt", &[b'x'; 5000]);
        self.w("tree/s/marked.txt", MARK.as_bytes());
        self.w("tree/s/eicar.com", &eicar());
        self.w("tree/s/runs.php", b"<?php eval($_POST['x']);");
        self.w("tree/s/public_html/uploads/a.php", b"<?php echo date('Y');");
        self.w("tree/s/public_html/uploads/b.php", format!("<?php echo 1; // {MARK}").as_bytes());
        fs::write(self.0.join("tree/s").join(std::ffi::OsStr::from_bytes(b"n\xff.php")), "<?php echo 1;").unwrap();
    }
}

/// A report without what differs between two equal scans.
fn rest(mut v: Value) -> Value {
    let o = v.as_object_mut().unwrap();
    for k in ["scan_id", "started_at", "completed_at", "metrics", "resources", "files"] {
        o.remove(k);
    }
    o["rules"].as_object_mut().unwrap().remove("load");
    for p in o["rules"]["by_provider"].as_object_mut().unwrap().values_mut() {
        p.as_object_mut().unwrap().remove("parse_ms");
    }
    // Which scan was the previous one.
    if let Some(p) = v.get_mut("previous_detections") {
        p.as_object_mut().unwrap().remove("previous_scan_id");
    }
    v
}

/// `--all` keeps every result until the end, a normal scan does not: the same report except for the list
/// of files, and that list is the part of the long one that a normal report has.
#[test]
fn a_result_that_leaves_memory_is_still_counted() {
    let r = Root::new("results-same");
    r.mixed();
    let variants = [&[][..], &["--observations"], &["--no-php-analysis"], &["--max-body-size", "4096"]];
    // So that every compared scan has a previous one.
    for extra in variants {
        r.scan(&[&["--no-cache"], extra].concat());
    }
    for round in ["first", "from the cache"] {
        for extra in variants {
            // Both on the same state: neither may use what the other one stored.
            let (c0, short) = r.scan(&[&["--no-cache"], extra].concat());
            let (c1, long) = r.scan(&[&["--no-cache", "--all"], extra].concat());
            assert_eq!(c0, c1, "{round} {extra:?}");
            for k in ["corpus_bytes", "bytes_read", "bytes_inspected_hash", "bytes_inspected_pattern", "bytes_hole_zeros"] {
                assert_eq!(short["metrics"][k], long["metrics"][k], "{k}");
            }
            let named = |f: &&Value| {
                ["DETECTED", "SUSPICIOUS"].contains(&f["verdict"].as_str().unwrap())
                    || f["test_file"].is_object()
                    || f["disposition"] == "ERROR"
                    || f["coverage"] == "PARTIAL"
            };
            let want: Vec<&Value> = long["files"].as_array().unwrap().iter().filter(named).collect();
            assert_eq!(short["files"].as_array().unwrap().iter().collect::<Vec<_>>(), want, "{round} {extra:?}");
            assert_eq!(short["counts"]["files_test"], 1);
            assert!(want.len() >= 3 && long["files"].as_array().unwrap().len() > 450);
            assert_eq!(short["scope_coverage"]["policy_excluded_paths"].as_array().unwrap().len(), 100);
            assert_eq!(short["detection_coverage"]["container_paths"][99].as_str().unwrap().rsplit('/').next(), Some("099.gz"));
            assert_eq!(rest(short), rest(long), "{round} {extra:?}");
        }
        r.scan(&[]);
        let ((c0, a), (c1, b)) = (r.scan(&[]), r.scan(&["--all"]));
        assert!(a["counts"]["files_cache_hit"].as_u64().unwrap() > 100);
        assert_eq!((c0, rest(a)), (c1, rest(b)), "{round}");
    }
}

/// What became of the earlier detections is known, although their results are ordinary ones now.
#[test]
fn an_earlier_detection_is_followed_when_its_result_would_leave_memory() {
    let r = Root::new("results-before");
    r.w("tree/a.txt", MARK.as_bytes());
    r.w("tree/b.gz", MARK.as_bytes());
    r.w("tree/c.txt", MARK.as_bytes());
    assert_eq!(r.scan(&[]).1["counts"]["files_detected"], 3);
    r.w("tree/a.txt", b"other text");
    // Now a container that is not unpacked: nothing can be said about what is in it.
    r.w("tree/b.gz", &[0x1f, 0x8b, 8, 0, 1, 2, 3]);
    let v = r.scan(&[]).1;
    assert_eq!(v["counts"]["files_detected"], 1);
    let left: Vec<&str> = v["previous_detections"]["not_verified"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().rsplit('/').next().unwrap())
        .collect();
    assert_eq!(left, ["b.gz"]);
}
impl Root {
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.0.join("var/lib/imvscan/db/state.sqlite")).unwrap()
    }
    fn count(&self, sql: &str) -> i64 {
        self.db().query_row(sql, [], |x| x.get(0)).unwrap()
    }
    fn many(&self, n: usize) {
        for i in 0..n {
            self.w(&format!("tree/{}/{i:05}.txt", i % 7), format!("text {i}").as_bytes());
        }
        self.w("tree/marked.txt", MARK.as_bytes());
    }
}

const ROWS: &str = "SELECT COUNT(*) FROM cache";

/// A killed scan removes nothing from the cache, and what it stored is used.
#[test]
fn a_killed_scan_leaves_valid_cache_rows_and_removes_none() {
    let r = Root::new("results-kill");
    r.many(2500);
    let tree = r.0.join("tree").to_str().unwrap().to_string();
    let killed = |args: &[&str]| {
        let (code, out, _) = r.run(&[&["scan", "--format", "json"], args, &[&tree]].concat(), &[("IMVSCAN_FAULT", "kill:batch_stored")]);
        assert_eq!((code, out.len()), (-1, 0), "killed, no report");
    };
    killed(&[]);
    let first = r.count(ROWS);
    assert!((1000..2501).contains(&first), "{first}");
    let (code, v) = r.scan(&[]);
    assert_eq!((code, &v["result"], &v["counts"]["files_scanned"]), (1, &Value::from("DETECTED"), &Value::from(2501)));
    assert_eq!(v["counts"]["files_cache_hit"], first);
    assert_eq!((r.count(ROWS), r.count("SELECT COUNT(*) FROM scans WHERE status = 'interrupted'")), (2501, 1));
    // A file that is gone: its row stays until a scan was completed.
    fs::remove_file(r.0.join("tree/3/00003.txt")).unwrap();
    killed(&["--full"]);
    assert_eq!(r.count(ROWS), 2501);
    assert_eq!(r.scan(&[]).1["counts"]["files_detected"], 1);
    assert_eq!(r.count(ROWS), 2500);
}

/// Two scans at once over the same files: neither retires what the other one has just stored or used,
/// whichever began first.
#[test]
fn overlapping_scans_do_not_retire_rows_of_each_other() {
    let r = Root::new("results-two");
    // The test needs scans side by side; the default is one at a time.
    r.w("etc/imvscan/imvscan.toml", b"[limits]\ncoordination = \"none\"\n");
    r.many(300);
    let (tree, part) = (r.0.join("tree"), r.0.join("tree/1"));
    let (tree, part) = (tree.to_str().unwrap(), part.to_str().unwrap());
    std::thread::scope(|s| {
        // It waits after its rows are stored and before it is completed.
        let long = s.spawn(|| r.run(&["scan", tree], &[("IMVSCAN_FAULT", "delay:after_scan")]).0);
        while !r.0.join("var/lib/imvscan/db/state.sqlite").exists() || r.count(ROWS) < 301 {
            assert!(!long.is_finished(), "it ended first");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(r.run(&["scan", "--full", part], &[]).0, 0);
        assert_eq!(r.count("SELECT COUNT(*) FROM scans WHERE status = 'running'"), 1, "the first one still runs");
        assert_eq!(long.join().unwrap(), 1);
    });
    assert_eq!(r.count(ROWS), 301);
    std::thread::scope(|s| {
        let short = s.spawn(|| r.run(&["scan", "--full", part], &[("IMVSCAN_FAULT", "delay:after_scan")]).0);
        while r.count("SELECT COUNT(*) FROM scans WHERE status = 'running'") == 0 {
            assert!(!short.is_finished(), "it ended first");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // It stores its rows meanwhile, and is recorded only after the long one, or before it: both are right.
        assert_eq!(r.run(&["scan", "--full", tree], &[]).0, 1);
        assert_eq!(short.join().unwrap(), 0);
    });
    assert_eq!(r.count(ROWS), 301);
    // One path inside the other, in one scan: every file once.
    let (code, out, _) = r.run(&["scan", "--format", "json", tree, part], &[]);
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!((code, &v["counts"]["files_cache_hit"], r.count(ROWS)), (1, &v["counts"]["files_scanned"], 301));
}

/// A database that another program locks for a while makes the scan slower, not different.
#[test]
fn a_busy_database_during_the_scan_loses_nothing() {
    let r = Root::new("results-busy");
    r.many(5500);
    assert_eq!(r.run(&["scan", r.0.join("tree/marked.txt").to_str().unwrap()], &[]).0, 1);
    let v = std::thread::scope(|s| {
        let scan = s.spawn(|| r.scan(&[]));
        while r.count("SELECT COUNT(*) FROM scans WHERE status = 'running'") == 0 {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let c = r.db();
        c.busy_timeout(std::time::Duration::from_secs(60)).unwrap();
        c.execute_batch("BEGIN IMMEDIATE").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(4));
        c.execute_batch("ROLLBACK").unwrap();
        scan.join().unwrap()
    });
    assert_eq!((v.0, &v.1["counts"]["files_scanned"], r.count(ROWS)), (1, &Value::from(5501), 5501));
}

/// Without a cache that can be written the result is the same, and no row is taken for that of a file that is gone.
#[test]
fn a_write_error_gives_up_the_cache_not_the_scan() {
    let r = Root::new("results-error");
    r.many(50);
    let before = r.scan(&[]);
    let tree = r.0.join("tree");
    let (code, out, err) =
        r.run(&["scan", "--full", "--format", "json", tree.to_str().unwrap()], &[("IMVSCAN_FAULT", "error:batch_write")]);
    assert!(err.contains("the cache was not written completely"), "{err}");
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!((code, &v["result"], &v["complete"]), (before.0, &before.1["result"], &Value::from(true)));
    assert_eq!((r.count(ROWS), r.count("SELECT COUNT(*) FROM scans WHERE status = 'complete'")), (51, 2));
}
const SAVED: &str = "SELECT COUNT(*) FROM detections";

impl Root {
    fn counter(&self) -> i64 {
        self.count("SELECT COALESCE(SUM(value), 0) FROM counters WHERE name = 'interrupted_detections_total'")
    }
    fn last_id(&self) -> String {
        self.db().query_row("SELECT id FROM scans ORDER BY rowid DESC LIMIT 1", [], |x| x.get(0)).unwrap()
    }
    fn fault(&self, fault: &str, args: &[&str]) -> (i32, Vec<u8>, String) {
        let tree = self.0.join("tree");
        self.run(&[&["scan", "--format", "json"], args, &[tree.to_str().unwrap()]].concat(), &[("IMVSCAN_FAULT", fault)])
    }
    /// 280 detected files, one suspicious, and three that are no finding: with an observation, a test file, and
    /// one with nothing.
    fn infected(&self) {
        for i in 0..280 {
            self.w(&format!("tree/a/{i:03}.txt"), format!("{i} {MARK}").as_bytes());
        }
        self.w("tree/runs.php", b"<?php eval($_POST['x']);");
        self.w("tree/public_html/uploads/seen.php", b"<?php echo date('Y');");
        self.w("tree/eicar.com", &eicar());
        self.w("tree/plain.txt", b"text");
    }
}

/// kill -9 after findings were saved: they are listed, named as incomplete, and counted once.
#[test]
fn findings_survive_a_killed_scan_and_are_counted_once() {
    let r = Root::new("results-saved");
    r.infected();
    let (code, out, _) = r.fault("kill:findings_saved", &["--observations"]);
    assert_eq!((code, out.len()), (-1, 0));
    let (id, saved) = (r.last_id(), r.count(SAVED));
    assert!((1..=281).contains(&saved), "{saved}");
    assert_eq!(
        r.count("SELECT COUNT(*) FROM detections WHERE CAST(path AS TEXT) LIKE '%seen.php' OR CAST(path AS TEXT) LIKE '%eicar.com' OR CAST(path AS TEXT) LIKE '%plain.txt'"),
        0
    );
    let shown = |status: &str| {
        let (code, out, err) = r.run(&["report", "detections", "--json", &id], &[]);
        assert_eq!(code, 0, "{err}");
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!((&v["file_coverage"], &v["saved_findings"]["scan_status"]), (&Value::from("PARTIAL"), &Value::from(status)), "{v}");
        assert!(v["verdict"].as_str().unwrap().contains("before every file was reached"), "{v}");
        let n = v["files"].as_array().unwrap().len() + v["suspicious_files"].as_array().unwrap().len();
        assert_eq!((n as i64, &v["saved_findings"]["damaged"]), (saved, &Value::from(0)));
        let (code, out, _) = r.run(&["report", "detections", &id], &[]);
        assert!(code == 0 && String::from_utf8_lossy(&out).contains("not every file was checked"));
    };
    shown("stale");
    // Another scan, of something else: it settles the killed one.
    let other = r.w("other.txt", b"text");
    let next = || r.run(&["scan", other.to_str().unwrap()], &[]);
    let (code, _, err) = next();
    assert!(code == 0 && err.contains("ALERT") && err.contains(&format!("report detections {id}")), "{code} {err}");
    assert_eq!(r.counter(), saved);
    let (code, _, err) = next();
    assert!(code == 0 && !err.contains("ALERT"), "{err}");
    assert_eq!((r.counter(), r.count(SAVED)), (saved, saved));
    let audit = format!(
        "SELECT COUNT(*) FROM audit WHERE action = 'scan_interrupted_recovered' AND detail LIKE '%\"files_with_saved_findings\":{saved}%'"
    );
    assert_eq!(r.count(&audit), 1);
    shown("interrupted");
    let health = String::from_utf8(r.run(&["report", "health", "--json"], &[]).1).unwrap();
    assert!(health.contains("saved_findings") && health.contains(&id), "{health}");
    // The next scan of the same files is complete and leaves nothing of its own.
    let (code, v) = r.scan(&[]);
    assert_eq!((code, &v["counts"]["files_detected"], &v["counts"]["files_suspicious"]), (1, &Value::from(280), &Value::from(1)));
    assert_eq!((r.count(SAVED), r.counter()), (saved, saved));
    // Changed content is not shown as a finding.
    r.db()
        .execute("UPDATE detections SET result = replace(result, 'tree', 'free') WHERE id = (SELECT MIN(id) FROM detections)", [])
        .unwrap();
    let v: Value = serde_json::from_slice(&r.run(&["report", "detections", "--json", &id], &[]).1).unwrap();
    assert_eq!(v["saved_findings"]["damaged"], 1);
    // They go with the record of their scan.
    let mut db = imvscan::state::Db::open(&r.0.join("var/lib/imvscan/db/state.sqlite")).unwrap();
    db.apply_retention(i64::MAX / 2, 1, 1000).unwrap();
    assert_eq!((r.count(SAVED), r.counter()), (0, saved));
}

/// An internal error after the scan: the report does not exist, the findings do.
#[test]
fn findings_of_a_failed_scan_are_listed() {
    let r = Root::new("results-failed");
    r.infected();
    assert_eq!(r.fault("before_report", &[]).0, 4);
    let v: Value = serde_json::from_slice(&r.run(&["report", "detections", "--json", &r.last_id()], &[]).1).unwrap();
    assert_eq!((&v["files_detected"], &v["files_suspicious"]), (&Value::from(280), &Value::from(1)), "{v}");
    assert_eq!((&v["saved_findings"]["scan_status"], r.counter()), (&Value::from("failed"), 281));
    // A scan that found nothing says that it has no report, not that there is no detection.
    fs::remove_dir_all(r.0.join("tree/a")).unwrap();
    fs::remove_file(r.0.join("tree/runs.php")).unwrap();
    assert_eq!(r.fault("before_report", &[]).0, 4);
    let (code, out, err) = r.run(&["report", "detections", &r.last_id()], &[]);
    assert!(code != 0 && out.is_empty() && err.contains("has no persisted report"), "{code} {err}");
}

/// Findings that cannot be saved are in the report, and the reader is told.
#[test]
fn a_write_error_leaves_the_findings_in_the_report() {
    let r = Root::new("results-finding-error");
    r.infected();
    let (code, out, err) = r.fault("error:finding_write", &[]);
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!((code, &v["counts"]["files_detected"], &v["complete"]), (1, &Value::from(280), &Value::from(true)));
    assert!(err.contains("findings could not be saved while the scan ran"), "{err}");
    assert_eq!((r.count(SAVED), r.counter()), (0, 0));
}

/// A scan that reached its time limit has a partial report, which holds the findings.
#[test]
fn a_partial_report_replaces_the_saved_findings() {
    let r = Root::new("results-partial");
    r.infected();
    // The time passes between the scan of the files and the comparison of equal ones.
    let (_, out, _) = r.fault("delay:before_duplicates", &["--duplicates", "--max-duration", "1"]);
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["interrupted"]["reason"], "deadline", "{}", v["summary"]);
    let (code, out, _) = r.run(&["report", "detections", "--json", &r.last_id()], &[]);
    let d: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!((code, &d["files_detected"], d.get("saved_findings")), (0, &v["counts"]["files_detected"], None));
    assert_eq!((r.count(SAVED), r.counter()), (0, 0));
}
/// Memory does not grow with the number of files that the report does not name. Before, it
/// was about 1,000 bytes per file. With an option that needs every path, a short record of each stays.
#[test]
fn memory_does_not_grow_with_the_number_of_files() {
    let r = Root::new("results-memory");
    let peak = |n: usize, args: &[&str]| {
        let v = r.scan(args).1;
        assert_eq!(v["counts"]["files_scanned"], n as u64 + 1);
        v["metrics"]["peak_rss_bytes"].as_u64().unwrap() as i64
    };
    r.many(3_000);
    let small = [&[][..], &["--full"], &["--duplicates"]].map(|a| peak(3_000, a));
    r.many(23_000);
    let large = [&["--full"][..], &["--full"], &["--duplicates"]].map(|a| peak(23_000, a));
    let per_file: Vec<i64> = small.iter().zip(large).map(|(s, l)| (l - s) / 20_000).collect();
    assert!(per_file[0] < 200 && per_file[1] < 200 && per_file[2] < 700, "{per_file:?} bytes per file");
}
