// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Scan under the governor: equal results for every worker and permit setting, time limit, exclusive admission and lease release
// Implements: ADR-072, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — equivalence, deadline and admission tests
// =============================================================================
//! The scan engine and the scan job under the governor. Resource settings (workers, permits
//! that change during the scan) never change a result; the time limit of a scan and a
//! signal always give a visibly incomplete one; with exclusive coordination a scan that may
//! not start says why, and a killed scan never blocks the next one. Limits run on a fake
//! clock; where a process is needed, real time only bounds a wait. All fixtures are synthetic.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use imvscan::config::Config;
use imvscan::engine::{ScanOptions, scan_all};
use imvscan::governor::{Ceilings, FakeClock, GovernorHandle, JobBudget, JobClass, LimitPolicy, NoTelemetry, Preset, StopReason};
use imvscan::intel::duplicates::Options;
use imvscan::model::{FileResult, Reason};
use imvscan::platform::CancelToken;
use imvscan::signatures::{RuleSet, load_dir};
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const MARKER: &[u8] = b"IMVSCAN-GOV-BUDGET-MARKER-51c9";

struct Root(PrivateDir);
impl Root {
    fn new() -> Self {
        Root(PrivateDir::new("gov-ba"))
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) {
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
    fn scans(&self) -> u64 {
        let o = self.run(&["report", "list", "--json"]);
        let v: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{}", text(&o.stderr)));
        v["scans"].as_array().map_or(0, |a| a.len() as u64)
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn json(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("no report: {}", text(&o.stderr)))
}

/// 300 files: clean, detected, over the size limit, and groups of identical files.
fn tree(r: &Root) -> RuleSet {
    let hex: String = MARKER.iter().map(|b| format!("{b:02x}")).collect();
    r.w("rules/t.ndb", format!("Synthetic.Gov.Budget:0:*:{hex}\n").as_bytes());
    r.w("rules/t.hdb", b"00000000000000000000000000000000:100:Test.Sized\n");
    for i in 0..300u32 {
        let d = match i % 10 {
            0 => [b"x".as_slice(), MARKER, &i.to_le_bytes()].concat(),
            1 => vec![b'a'; 70_000 + (i as usize % 3)],
            2 | 3 => vec![b'd'; 500 + (i as usize % 4)],
            _ => format!("file {i}\n").into_bytes(),
        };
        r.w(&format!("tree/d{}/f{i:03}", i % 7), &d);
    }
    load_dir(&r.p("rules")).unwrap()
}

fn config(workers: usize) -> Config {
    let mut c = Config::default();
    c.scan.workers = workers;
    c.scan.max_body_size = 64 * 1024;
    c
}

/// Results and duplicate report as JSON.
fn results(r: &Root, rules: &RuleSet, job: &JobBudget) -> (String, Vec<FileResult>) {
    let opts = ScanOptions { duplicates: Some(Options { min_size: 1 }), ..ScanOptions::governed(job) };
    let (files, dup) = scan_all(&[r.p("tree")], rules, &opts);
    let dup = dup.unwrap();
    assert_eq!(job.usage().bytes_reread, dup.reads.partial_bytes + dup.reads.full_bytes, "every byte read is accounted");
    (serde_json::to_string(&(&files, &dup)).unwrap(), files)
}

#[test]
fn results_are_identical_for_every_resource_setting() {
    let r = Root::new();
    let rules = tree(&r);
    let (want, files) = results(&r, &rules, &JobBudget::manual(&config(1), CancelToken::new()));
    for part in ["Synthetic.Gov.Budget", "size_limit", "\"groups\":[{"] {
        assert!(want.contains(part), "the fixture has {part}");
    }
    let bytes: u64 = files.iter().map(|f| f.bytes_read).sum();
    for workers in [1, 2, 5, 16] {
        for permits in [1, workers, 0] {
            let job = JobBudget::manual(&config(workers), CancelToken::new());
            let done = AtomicBool::new(false);
            let got = std::thread::scope(|s| {
                if permits > 0 {
                    job.set_worker_permits(permits);
                } else {
                    // Permits change all the time while the scan runs.
                    s.spawn(|| {
                        for n in (1..=workers).cycle() {
                            job.set_worker_permits(n);
                            if done.load(Ordering::SeqCst) {
                                break;
                            }
                            std::thread::yield_now();
                        }
                    });
                }
                let got = results(&r, &rules, &job).0;
                done.store(true, Ordering::SeqCst);
                got
            });
            assert!(got == want, "{workers} workers, {permits} permits: the result differs");
            assert_eq!(job.usage().bytes_read, bytes, "{workers} workers, {permits} permits");
            assert_eq!(job.worker_permits().1, 0, "every permit was returned");
        }
    }
}

fn ticking(step: Duration, max_duration_s: u64) -> JobBudget {
    let clock = FakeClock::new();
    clock.step_per_reading(step);
    let g = GovernorHandle::with_clock(Preset::Manual, 4, Ceilings::default(), Box::new(NoTelemetry), clock.clock()).unwrap();
    let mut cfg = config(4);
    cfg.scan.max_duration_s = max_duration_s;
    g.job_budget(JobClass::Reader, LimitPolicy::from_config(&cfg), CancelToken::new())
}

/// The deadline may pass at any point of a scan: whatever was not done is visible.
#[test]
fn a_deadline_at_any_point_is_never_a_clean_result() {
    let r = Root::new();
    let rules = tree(&r);
    let (want, all) = results(&r, &rules, &ticking(Duration::ZERO, 1));
    let mut stops = 0;
    // The number of clock readings before the deadline: from the first check to more than a scan has.
    for readings in [1, 2, 10, 100, 500, 900, 1500, 2500, 1_000_000_000] {
        let job = ticking(Duration::from_nanos(1_000_000_000 / readings), 1);
        let (got, files) = results(&r, &rules, &job);
        match job.cancel().stop_reason() {
            None => assert!(got == want, "{readings}: not stopped, so nothing may be missing"),
            Some(stop) => {
                stops += 1;
                assert_eq!(stop, StopReason::Deadline);
                assert!(files.len() <= all.len());
                for f in &files {
                    let full = all.iter().find(|a| a.path == f.path).unwrap();
                    let cut = f.reasons.contains(&Reason::DeadlineReached);
                    let same = serde_json::to_value(f).unwrap() == serde_json::to_value(full).unwrap();
                    assert!(same || (cut && f.is_incomplete()), "{readings}: {f:?}");
                }
            }
        }
    }
    assert!(stops >= 5, "{stops}");
}

const HUGE: u64 = 64 << 30;

/// An installation whose tree `busy` takes minutes to hash (holes, no I/O).
fn installation(coordination: &str) -> Root {
    let r = Root::new();
    r.w("etc/imvscan/rules.d/local.hsb", format!("{}:*:Test.Wild:73\n", "ab".repeat(32)).as_bytes());
    r.w(
        "etc/imvscan/imvscan.toml",
        format!("[scan]\nsparse_hole_base = \"unlimited\"\n[limits]\ncoordination = \"{coordination}\"\n").as_bytes(),
    );
    r.w("busy/small.txt", b"small");
    let f = File::create(r.p("busy/huge.bin")).unwrap();
    f.set_len(HUGE).unwrap();
    f.write_all_at(b"data", 1 << 30).unwrap();
    r.w("idle/clean.txt", b"clean");
    let o = r.run(&["signatures", "compile"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    r
}

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A scan of `busy` that has started and holds the lease if there is one.
fn busy(r: &Root) -> Running {
    let c = r.cmd(&["scan"]).arg(r.p("busy")).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let c = Running(c);
    let db = r.p("var/lib/imvscan/db/state.sqlite");
    let t0 = Instant::now();
    let running = |db: &Path| -> Option<i64> {
        let c = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        c.query_row("SELECT COUNT(*) FROM scans WHERE status = 'running'", [], |x| x.get(0)).ok()
    };
    while running(&db).unwrap_or(0) == 0 {
        assert!(t0.elapsed() < Duration::from_secs(120), "the scan never started");
        std::thread::sleep(Duration::from_millis(5));
    }
    c
}

#[test]
fn the_time_limit_ends_a_scan_as_incomplete_and_says_so() {
    let r = installation("none");
    let path = r.p("busy").to_string_lossy().into_owned();
    let has = |f: &Value, reason: &str| f["reasons"].as_array().unwrap().iter().any(|x| x == reason);
    // The limit counts from the start of the scan. With slow disk syncs it can pass before the large file
    // is opened: also a correct end, checked here, but not the one this test is about. Then the
    // limit is doubled; it always ends long before the file is hashed.
    let (o, v) = [1u64, 2, 4, 8, 16, 32]
        .into_iter()
        .map(|limit| {
            let o = r.run(&["scan", "--all", "--max-duration", &limit.to_string(), &path]);
            let v = json(&o);
            assert_eq!((o.status.code(), v["result"].as_str(), v["complete"].as_bool()), (Some(2), Some("INCOMPLETE"), Some(false)), "{v}");
            assert_eq!(v["interrupted"]["reason"], "deadline", "{v}");
            assert_eq!(v["resources"]["max_duration_s"], limit);
            assert!(v["resources"]["elapsed_ms"].as_u64().unwrap() >= limit * 1000, "{}", v["resources"]);
            (o, v)
        })
        .find(|(_, v)| {
            v["files"].as_array().unwrap().iter().any(|f| f["path"].as_str().unwrap().ends_with("huge.bin") && has(f, "hash_incomplete"))
        })
        .expect("no limit ended the scan while it hashed the large file");
    let huge = v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with("huge.bin")).unwrap();
    assert!(has(huge, "deadline_reached"), "{huge}");
    assert_eq!(v["counts"]["incomplete_by_reason"]["deadline_reached"], 1);
    let e = text(&o.stderr);
    assert!(e.contains("INTERRUPTED by the time limit") && !e.contains("cancellation code"), "{e}");
    assert!(v["overview"].to_string().contains("raise_time_limit"), "{}", v["overview"]);
    // Kept as a partial report and an interrupted record; never a completed scan. The file that was cut off is not cached.
    let id = v["scan_id"].as_str().unwrap();
    assert!(
        r.p(&format!("var/lib/imvscan/reports/{id}.partial.json")).exists() && !r.p(&format!("var/lib/imvscan/reports/{id}.json")).exists()
    );
    let small = r.p("busy/small.txt").to_string_lossy().into_owned();
    let c =
        rusqlite::Connection::open_with_flags(r.p("var/lib/imvscan/db/state.sqlite"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let cut_off = "SELECT COUNT(*) FROM cache WHERE CAST(path AS TEXT) LIKE '%huge.bin'";
    assert_eq!(c.query_row(cut_off, [], |x| x.get::<_, i64>(0)), Ok(0), "never as if it had been checked");
    assert_eq!(r.run(&["scan", &small]).status.code(), Some(0));
    // A limit that is not reached changes nothing.
    let o = r.run(&["scan", "--full", "--max-duration", "600", &small]);
    let v = json(&o);
    assert_eq!((o.status.code(), v["complete"].as_bool(), v.get("interrupted")), (Some(0), Some(true), None), "{v}");
    for bad in ["-1", "604801", "x"] {
        assert_eq!(r.run(&["scan", &format!("--max-duration={bad}"), &small]).status.code(), Some(3), "{bad}");
    }
}

#[test]
fn an_exclusive_scan_defers_the_next_one_and_a_kill_releases_it() {
    let r = installation("exclusive");
    let (busy_dir, idle) = (r.p("busy").to_string_lossy().into_owned(), r.p("idle").to_string_lossy().into_owned());
    let mut first = busy(&r);
    let before = r.scans();
    for (args, reason) in [
        (vec!["scan", idle.as_str()], "slot"),
        (vec!["scan", busy_dir.as_str()], "scope_overlap"),
        (vec!["scan", "--wait-admission", "1", idle.as_str()], "slot"),
    ] {
        let o = r.run(&args);
        let e = text(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{e}");
        assert!(e.contains(&format!("DEFERRED ({reason})")) && e.contains(&format!("process {}", first.0.id())), "{e}");
        assert!(o.stdout.is_empty(), "no report: {}", text(&o.stdout));
    }
    assert_eq!(r.scans(), before, "a deferred scan leaves no record");
    // SIGKILL: no code of the first scan runs any more; the kernel releases the lease.
    first.0.kill().unwrap();
    first.0.wait().unwrap();
    let o = r.run(&["scan", &idle]);
    let v = json(&o);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert_eq!(v["resources"]["coordination"], serde_json::json!({"mode": "exclusive", "cause": "administrator_exclusive"}));
    assert_eq!(fs::read(r.p("run/imvscan/locks/reader.lock")).unwrap(), b"", "nothing is left in the lease after the scan");
}

#[test]
fn a_waiting_scan_starts_when_the_running_one_ends() {
    let r = installation("exclusive");
    let mut first = busy(&r);
    let waiting =
        r.cmd(&["scan", "--wait-admission", "600"]).arg(r.p("idle")).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    first.0.kill().unwrap();
    first.0.wait().unwrap();
    let o = waiting.wait_with_output().unwrap();
    let v = json(&o);
    assert_eq!((o.status.code(), v["complete"].as_bool()), (Some(0), Some(true)), "{}", text(&o.stderr));
    assert!(v["resources"]["admission_wait_ms"].as_u64().unwrap() > 0, "{}", v["resources"]);
    assert_eq!(v["resources"]["wait_reasons"], serde_json::json!(["ADMISSION_DEFERRED"]));
}

/// The default: as before, scans know nothing of each other, and the report says so.
#[test]
fn without_coordination_scans_run_side_by_side() {
    let r = installation("none");
    let _first = busy(&r);
    let o = r.run(&["scan", &r.p("idle").to_string_lossy()]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert_eq!(json(&o)["resources"]["coordination"], serde_json::json!({"mode": "none"}));
    assert!(!r.p("run/imvscan/locks/reader.lock").exists());
}

#[test]
fn an_unknown_coordination_is_a_configuration_error() {
    let r = Root::new();
    r.w("etc/imvscan/imvscan.toml", b"[limits]\ncoordination = \"shared\"\n");
    let o = r.run(&["scan", "/nonexistent"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o.stderr));
    assert!(text(&o.stderr).contains("coordination") || text(&o.stderr).contains("shared"), "{}", text(&o.stderr));
}
