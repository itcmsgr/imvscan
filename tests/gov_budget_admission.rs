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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use imvscan::config::Config;
use imvscan::engine::{ScanOptions, scan_all};
use imvscan::generation;
use imvscan::governor::telemetry::{
    DeviceClass, DiskSample, FakeTelemetry, IoValues, Pressure, PressureLine, Reading, Sample, TelemetrySource,
};
use imvscan::governor::{
    Ceilings, FakeClock, GovernorHandle, Growth, JobBudget, JobClass, JobKind, LimitPolicy, NoTelemetry, Preset, ReasonCode, StopReason,
    heavy, run_controlled_every,
};
use imvscan::intel::duplicates::Options;
use imvscan::model::{FileResult, Reason};
use imvscan::platform::CancelToken;
use imvscan::platform::paths::Paths;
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
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args);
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

/// Nothing is known but that no program waits.
fn calm() -> Sample {
    let none = Reading::Known(Pressure { some: PressureLine::default(), full: Reading::Unsupported });
    let mut s = Sample::unavailable();
    (s.cpu.pressure.host, s.io.pressure.host, s.memory.pressure.host) = (none, none, none);
    s
}

/// Others need the server from the first second on: half of the workers, the same findings.
#[test]
fn a_scan_that_slows_down_for_others_finds_the_same() {
    let r = Root::new();
    let rules = tree(&r);
    let want = results(&r, &rules, &JobBudget::manual(&config(1), CancelToken::new())).0;
    let mut s = calm();
    // Whose use it is cannot be told here: that counts as others.
    s.cpu.pressure.host =
        Reading::Known(Pressure { some: PressureLine { avg10: 9000, ..PressureLine::default() }, full: Reading::Unsupported });
    let g = GovernorHandle::new(Preset::Auto, 4, Ceilings::default(), Box::new(FakeTelemetry::new([s]))).unwrap();
    let job = g.job_budget(JobClass::Reader, LimitPolicy::from_config(&config(4)), CancelToken::new());
    let (got, seen) = run_controlled_every(
        &g,
        &job,
        Duration::from_millis(1),
        || false,
        || {
            while job.worker_permits().0 != 2 {
                std::thread::yield_now();
            }
            job.set_read_share(Some(50), true);
            results(&r, &rules, &job).0
        },
    );
    let seen = seen.unwrap();
    assert!(got == want, "the result differs");
    assert_eq!((seen.slowed, seen.slowed_for), (1, vec![ReasonCode::CpuContention]));
    assert_eq!(g.decisions().0.iter().map(|d| (d.from, d.to)).collect::<Vec<_>>(), [(4, 2)]);
}

/// Workers that come and go while the scan runs change no finding, and those that never get a turn do not keep it from ending.
#[test]
fn a_scan_whose_workers_grow_finds_the_same() {
    let r = Root::new();
    let rules = tree(&r);
    let want = results(&r, &rules, &JobBudget::manual(&config(1), CancelToken::new())).0;
    for change in [false, true] {
        let job = JobBudget::manual(&config(1), CancelToken::new());
        job.allow_growth(Growth { set: 1, most: 6, cpus: 6, worker_bytes: 0 });
        assert_eq!((job.worker_threads(), job.worker_permits().0), (6, 1));
        let done = AtomicBool::new(false);
        let got = std::thread::scope(|s| {
            s.spawn(|| {
                for n in [2, 6, 1, 4, 3].into_iter().cycle().take_while(|_| change && !done.load(Ordering::SeqCst)) {
                    job.set_worker_permits(n);
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            let got = results(&r, &rules, &job).0;
            done.store(true, Ordering::SeqCst);
            got
        });
        assert!(got == want, "the result differs");
        assert_eq!(job.work().queued, 0);
    }
}

/// Under `auto` never more workers than CPUs, whatever is set, and the report has both numbers.
#[test]
fn auto_never_uses_more_workers_than_cpus() {
    let r = installation("exclusive");
    r.w("etc/imvscan/imvscan.toml", b"[governor]\npreset = \"auto\"\n");
    let cpus = std::thread::available_parallelism().unwrap().get() as u64;
    let v = json(&r.run(&["scan", "--workers", "200", &r.p("idle").to_string_lossy()]));
    let s = &v["resources"]["server"];
    assert_eq!((s["workers_set"].as_u64(), s["cpus"].as_u64()), (Some(200), Some(cpus)), "{s}");
    assert!((1..=cpus).contains(&s["most_workers"].as_u64().unwrap()) && v["resources"]["workers"].as_u64().unwrap() <= cpus, "{v}");
}

/// Without pressure values half of the workers that were set run from the first sample on, and the report says so.
#[test]
fn without_pressure_values_half_of_the_workers_that_were_set_run() {
    let clock = FakeClock::new();
    let mut s = calm();
    s.io.pressure.host = Reading::Unsupported;
    let g = GovernorHandle::with_clock(Preset::Auto, 2, Ceilings::default(), Box::new(FakeTelemetry::new([s])), clock.clock()).unwrap();
    for (set, want) in [(8, 4), (2, 1)] {
        let job = g.job_budget(JobClass::Reader, LimitPolicy::from_config(&config(2)), CancelToken::new());
        job.allow_growth(Growth { set, most: 8, cpus: 8, worker_bytes: 0 });
        let from = Instant::now();
        let work = || {
            while job.worker_permits().0 != want && from.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(1));
            }
            std::thread::sleep(Duration::from_millis(20));
            job.worker_permits().0
        };
        let (ran, seen) = run_controlled_every(&g, &job, Duration::from_millis(1), || false, work);
        let seen = seen.unwrap();
        assert_eq!((ran, seen.most_workers, seen.pressure_source), (want, want, "fallback"), "{set} set");
    }
}

/// What one more worker can need: its file, twice, the analysis, and as much as the rules, because the memory of a scanner for own
/// rule sets was not measured. If the size of the rules is not known there is no growth.
#[test]
fn a_new_worker_counts_with_its_largest_file_and_the_rules() {
    const MB: u64 = 1 << 20;
    let mut cfg = Config::default();
    cfg.scan.max_body_size = 256 << 20;
    let of = |cfg: &Config, rules, budget: Option<u64>| {
        let ceilings = Ceilings { memory_mib: budget, ..Ceilings::default() };
        imvscan::scanjob::growth(cfg, &ceilings, 2, 16, rules, true)
    };
    let g = of(&cfg, 300 * MB, None);
    assert!(g.worker_bytes >= (2 * 256 + 300) * MB, "{g:?}");
    assert_eq!((g.set, g.most), (2, 8));
    assert_eq!(of(&cfg, 0, None).worker_bytes, u64::MAX);
    // The budget holds the new workers with their rules too.
    let two = imvscan::scanjob::memory_need(300 * MB, 2, 256 << 20, true) / MB + 1;
    assert_eq!(of(&cfg, 300 * MB, Some(two + 800)).most, 2);
    assert_eq!(of(&cfg, 300 * MB, Some(two + 820)).most, 3);
}

/// GOV-C-05: only the hard limit of the kernel refuses a scan. Little free memory is said, and a limit that cannot be read is never
/// taken for no limit.
#[test]
fn what_a_scan_can_need_is_compared_with_the_limit_of_the_kernel() {
    use imvscan::scanjob::{MemoryFit, MemoryRoom};
    const MB: u64 = 1 << 20;
    let fit = |limit, free| MemoryRoom { limit, free }.fit(100 * MB);
    let known = |mb: u64| Reading::Known(mb * MB);
    assert_eq!(fit(known(99), known(4000)), MemoryFit::AboveLimit(99 * MB));
    assert_eq!(fit(known(99), known(10)), MemoryFit::AboveLimit(99 * MB), "the limit comes first");
    assert_eq!(fit(known(99), Reading::Error), MemoryFit::AboveLimit(99 * MB));
    assert_eq!(fit(known(100), known(100)), MemoryFit::Fits);
    assert_eq!(fit(known(100), known(99)), MemoryFit::AboveFree(99 * MB));
    for none in [Reading::Unlimited, Reading::Unsupported] {
        assert_eq!(fit(none, known(100)), MemoryFit::Fits);
        assert_eq!(fit(none, known(99)), MemoryFit::AboveFree(99 * MB));
        assert_eq!(fit(none, Reading::Error), MemoryFit::Fits, "no limit is known not to exist, only the free memory is not known");
    }
    for unread in [Reading::Unknown, Reading::Error] {
        assert_eq!(fit(unread, known(4000)), MemoryFit::LimitNotKnown);
        assert_eq!(fit(unread, known(10)), MemoryFit::LimitNotKnown);
    }
    assert_eq!(MemoryFit::Fits.text(MB), None);
    let text = MemoryFit::AboveLimit(99 * MB + 1).text(100 * MB + 1).unwrap();
    assert!(text.contains("can need 101 MiB") && text.contains("at most 99 MiB"), "{text}");
}

/// With files that wait and a calm server the sampler really adds workers, and the report says how many there were.
#[test]
fn the_sampler_adds_workers_to_the_job() {
    let mut s = calm();
    (s.cpu.busy_permille, s.cpu.own_permille) = (Reading::Known(100), Reading::Known(100));
    (s.memory.total_bytes, s.memory.available_bytes) = (Reading::Known(8 << 30), Reading::Known(6 << 30));
    s.memory.cgroup_max_bytes = Reading::Unlimited;
    let mut io = IoValues::all(&Reading::<()>::Unknown);
    (io.read_bytes_per_s, io.write_bytes_per_s, io.requests_per_s) = (Reading::Known(0), Reading::Known(0), Reading::Known(0));
    s.disks = vec![DiskSample { major: 8, minor: 0, class: DeviceClass::Ssd, io }];
    (s.io.own_bytes_per_s, s.io.own_requests_per_s) = (Reading::Known(0), Reading::Known(0));
    let clock = FakeClock::new();
    let g = GovernorHandle::with_clock(Preset::Auto, 2, Ceilings::default(), Box::new(FakeTelemetry::new([s])), clock.clock()).unwrap();
    let job = g.job_budget(JobClass::Reader, LimitPolicy::from_config(&config(2)), CancelToken::new());
    job.allow_growth(Growth { set: 2, most: 3, cpus: 4, worker_bytes: 1 << 20 });
    job.file_queued();
    let from = Instant::now();
    let work = || {
        while job.worker_permits().0 < 3 && from.elapsed() < Duration::from_secs(20) {
            clock.advance(Duration::from_millis(200));
            std::thread::sleep(Duration::from_millis(1));
        }
        job.worker_permits().0
    };
    let (most, seen) = run_controlled_every(&g, &job, Duration::from_millis(1), || false, work);
    let seen = seen.unwrap();
    assert_eq!((most, seen.most_workers, seen.slowed, seen.slowed_for), (3, 3, 0, vec![]));
    assert_eq!(job.worker_permits().0, 2, "what the sampler set ends with it");
    assert_eq!(g.decisions().0.iter().map(|d| (d.from, d.to)).collect::<Vec<_>>(), [(2, 3)]);
}

/// The job sets the share itself: a file in memory costs nothing, and a file whose whole work counts makes the next one wait.
#[test]
fn the_whole_work_on_a_file_counts_when_its_reads_do_not_show_what_it_costs() {
    let r = Root::new();
    let rules = tree(&r);
    let time = |share: Option<u64>, whole: bool| {
        let job = JobBudget::manual(&config(1), CancelToken::new());
        job.set_read_share(share, whole);
        let t0 = Instant::now();
        let found = results(&r, &rules, &job).0;
        (t0.elapsed(), job.usage().governor_wait_ms, found)
    };
    let (free, waited, want) = time(None, false);
    assert_eq!(waited, 0);
    let (whole, waited, got) = time(Some(5), true);
    assert!(got == want, "the result differs");
    assert!(waited > 0 && whole > free, "{whole:?} {free:?}");
}

/// The limit of the administrator, with real files that are not in memory: the average holds, the report names it, and the
/// findings are the same. A value that makes no sense is refused.
#[test]
fn the_read_limit_of_the_administrator_holds_and_is_named() {
    let r = installation("none");
    let mut big = vec![0u8; 12 << 20];
    big.iter_mut().enumerate().for_each(|(i, b)| *b = (i % 251) as u8);
    for n in 0..2 {
        r.w(&format!("big/{n}.bin"), &big);
    }
    let dir = r.p("big").to_string_lossy().into_owned();
    let scan = |limit: &str| {
        r.w("etc/imvscan/imvscan.toml", format!("[governor]\nmax_read_mib_per_second = {limit}\n").as_bytes());
        for n in 0..2 {
            let f = File::open(r.p(&format!("big/{n}.bin"))).unwrap();
            f.sync_all().unwrap();
            rustix::fs::fadvise(&f, 0, None, rustix::fs::Advice::DontNeed).unwrap();
        }
        r.run(&["scan", "--full", &dir])
    };
    let (free, bound) = (json(&scan("0")), json(&scan("8")));
    let (f, b) = (&free["resources"], &bound["resources"]);
    assert_eq!((&f["max_read_bytes_per_s"], &f["read_limit_wait_ms"]), (&Value::Null, &Value::from(0)));
    assert_eq!(b["max_read_bytes_per_s"], 8 << 20);
    assert_eq!((&free["counts"], &free["files"]), (&bound["counts"], &bound["files"]));
    // A file system in memory has no disk whose bytes could be counted.
    if rustix::fs::statfs(r.p("big")).unwrap().f_type as u64 != 0x0102_1994 {
        assert!(b["elapsed_ms"].as_u64().unwrap() >= 1500, "24 MiB with 8 MiB per second: {b}");
        assert!(b["read_limit_wait_ms"].as_u64().unwrap() > 0 && b["wait_reasons"].to_string().contains("ADMIN_LIMIT_REACHED"), "{b}");
    }
    for bad in ["-1", "0.5", "\"fast\""] {
        let o = scan(bad);
        assert!(o.status.code() == Some(3) && text(&o.stderr).contains("line 2, max_read_mib_per_second: "), "{bad}: {}", text(&o.stderr));
    }
}

/// The pressure on memory that every sample shows, set by the test.
#[derive(Debug, Clone, Default)]
struct Pressed(Arc<AtomicBool>);

impl TelemetrySource for Pressed {
    fn sample(&self) -> Sample {
        let avg10 = if self.0.load(Ordering::SeqCst) { 9000 } else { 0 };
        let line = PressureLine { avg10, ..PressureLine::default() };
        let mut s = calm();
        s.memory.pressure.host = Reading::Known(Pressure { some: line, full: Reading::Known(line) });
        s
    }
}

fn pressed(cfg: &Config) -> (Pressed, FakeClock, GovernorHandle, JobBudget) {
    let (p, clock) = (Pressed::default(), FakeClock::new());
    p.0.store(true, Ordering::SeqCst);
    let g = GovernorHandle::with_clock(Preset::Auto, 4, Ceilings::default(), Box::new(p.clone()), clock.clock()).unwrap();
    let job = g.job_budget(JobClass::Reader, LimitPolicy::from_config(cfg), CancelToken::new());
    (p, clock, g, job)
}

/// Runs `work` while the clock goes on a second each millisecond.
fn with_time<T: Send>(clock: &FakeClock, work: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        let t = s.spawn(work);
        while !t.is_finished() {
            clock.advance(Duration::from_secs(1));
            std::thread::sleep(Duration::from_millis(1));
        }
        t.join().unwrap()
    })
}

/// During a pause the scan looks at nothing: what is new by its end is found like everything else.
#[test]
fn a_paused_scan_reads_nothing_and_then_finds_everything() {
    let r = Root::new();
    let rules = tree(&r);
    let (pressure, clock, g, job) = pressed(&config(4));
    let (got, seen) = run_controlled_every(
        &g,
        &job,
        Duration::from_millis(1),
        || false,
        || {
            while !job.is_paused() {
                std::thread::yield_now();
            }
            std::thread::scope(|s| {
                let scan = s.spawn(|| results(&r, &rules, &job).0);
                std::thread::sleep(Duration::from_millis(200));
                assert!(!scan.is_finished() && job.worker_permits().1 == 0 && job.usage().bytes_read == 0, "{:?}", job.usage());
                r.w("tree/late/new.bin", MARKER);
                pressure.0.store(false, Ordering::SeqCst);
                with_time(&clock, || scan.join().unwrap())
            })
        },
    );
    let seen = seen.unwrap();
    let want = results(&r, &rules, &JobBudget::manual(&config(1), CancelToken::new())).0;
    assert!(got == want && got.contains("late/new.bin"), "the result differs");
    assert_eq!((seen.paused, seen.slowed_for, job.stop_reason()), (1, vec![ReasonCode::MemoryPressureHigh], None));
    assert!(seen.paused_ms > 0 && job.usage().governor_wait_ms > 0);
}

#[test]
fn a_scan_that_would_pause_for_too_long_ends_and_is_never_complete() {
    let r = Root::new();
    let rules = tree(&r);
    let (_pressure, clock, g, job) = pressed(&config(4));
    let (files, seen) = run_controlled_every(
        &g,
        &job,
        Duration::from_millis(1),
        || false,
        || {
            while !job.is_paused() {
                std::thread::yield_now();
            }
            with_time(&clock, || results(&r, &rules, &job).1)
        },
    );
    assert_eq!((job.stop_reason(), files.len()), (Some(StopReason::PauseBound), 0));
    assert!(seen.unwrap().paused_ms >= 900_000);
}

/// A disk that fills up while the scan runs: the scan ends, keeps what it found and is not complete.
#[test]
fn a_disk_that_fills_up_ends_the_scan() {
    let r = Root::new();
    let rules = tree(&r);
    let g = GovernorHandle::new(Preset::Auto, 1, Ceilings::default(), Box::new(FakeTelemetry::new([calm()]))).unwrap();
    let job = g.job_budget(JobClass::Reader, LimitPolicy::from_config(&config(1)), CancelToken::new());
    let full = AtomicBool::new(false);
    let ((before, after), _) = run_controlled_every(
        &g,
        &job,
        Duration::from_millis(1),
        || full.load(Ordering::SeqCst),
        || {
            let before = results(&r, &rules, &job).1.len();
            full.store(true, Ordering::SeqCst);
            while job.stop_reason().is_none() {
                std::thread::yield_now();
            }
            (before, scan_all(&[r.p("tree")], &rules, &ScanOptions::governed(&job)).0.len())
        },
    );
    assert!(before > 0 && after == 0);
    assert_eq!(job.stop_reason(), Some(StopReason::DiskFloor));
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

/// Every thread of a scan with the preset auto makes way for other programs; manual leaves the priority alone.
#[test]
fn auto_lowers_the_priority_of_every_thread_and_manual_does_not() {
    let own = rustix::process::getpriority_process(None).unwrap();
    let yielding = i32::from(imvscan::governor::preset::YIELDING_NICE);
    for (preset, want) in [("manual", own), ("auto", own.max(yielding))] {
        let r = installation("exclusive");
        let text = fs::read_to_string(r.p("etc/imvscan/imvscan.toml")).unwrap();
        r.w("etc/imvscan/imvscan.toml", format!("{text}[governor]\npreset = \"{preset}\"\n").as_bytes());
        let scan = busy(&r);
        // The worker reads its large file for a long time, so its thread is there.
        let t0 = Instant::now();
        let nice = loop {
            let tasks = fs::read_dir(format!("/proc/{}/task", scan.0.id())).unwrap();
            let stat = tasks.filter_map(|t| fs::read_to_string(t.unwrap().path().join("stat")).ok());
            let nice: Vec<i32> = stat.map(|s| s[s.rfind(')').unwrap() + 2..].split(' ').nth(16).unwrap().parse().unwrap()).collect();
            if nice.len() > 1 {
                break nice;
            }
            assert!(t0.elapsed() < Duration::from_secs(60), "no worker");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(nice.iter().filter(|n| **n == want).count() > 1, "{preset}: {nice:?}, wanted {want}");
        drop(scan);
        let v = json(&r.run(&["scan", &r.p("idle").to_string_lossy()]));
        assert_eq!((v["resources"]["preset"].as_str(), v["resources"]["nice"].as_i64()), (Some(preset), Some(want.into())));
        // What others used is looked at only when somebody can act on it.
        assert_eq!(v["resources"]["server"]["samples"].as_u64().is_some_and(|n| n > 0), preset == "auto", "{}", v["resources"]);
    }
    let r = Root::new();
    r.w("etc/imvscan/imvscan.toml", b"[governor]\npreset = \"background\"\n");
    let o = r.run(&["scan", "/"]);
    assert!(o.status.code() == Some(3) && text(&o.stderr).contains("governor.preset"), "{}", text(&o.stderr));
}

/// The default, without any setting, for two scans side by side: the second one is told to come back (exit code 2) and leaves no
/// scan record and no report, and the first one ends as if it had been alone.
#[test]
fn by_default_the_first_of_two_scans_is_not_disturbed() {
    let r = installation("none");
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nsparse_hole_base = \"unlimited\"\n");
    r.w("first/clean.txt", b"clean");
    File::create(r.p("first/holes.bin")).unwrap().set_len(1 << 30).unwrap();
    let (first, idle) = (r.p("first").to_string_lossy().into_owned(), r.p("idle").to_string_lossy().into_owned());
    let o = r.run(&["scan", "--full", &first]);
    let (alone_code, alone) = (o.status.code(), json(&o));
    let out = File::create(r.p("first.json")).unwrap();
    let mut child = Running(r.cmd(&["scan", "--full", &first]).stdout(out).stderr(Stdio::null()).spawn().unwrap());
    let signal = |name: &str| assert!(Command::new("kill").args([name, &child.0.id().to_string()]).status().unwrap().success());
    // Hold it while it has the lease, so that the two really overlap.
    let running = || {
        let db = r.p("var/lib/imvscan/db/state.sqlite");
        let c = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        c.query_row("SELECT COUNT(*) FROM scans WHERE status = 'running'", [], |x| x.get::<_, i64>(0)).ok()
    };
    let t0 = Instant::now();
    while running() != Some(1) {
        assert!(t0.elapsed() < Duration::from_secs(120), "the scan never started");
        std::thread::sleep(Duration::from_millis(2));
    }
    signal("-STOP");
    let o = r.run(&["scan", &idle]);
    let still = running();
    signal("-CONT");
    assert_eq!((o.status.code(), o.stdout.len(), still), (Some(2), 0, Some(1)), "{}", text(&o.stderr));
    let code = child.0.wait().unwrap().code();
    let v: Value = serde_json::from_slice(&fs::read(r.p("first.json")).unwrap()).unwrap();
    assert_eq!((code, &v["complete"], &v["result"]), (alone_code, &Value::Bool(true), &alone["result"]));
    assert_eq!((&v["counts"], &v["files"]), (&alone["counts"], &alone["files"]));
    assert_eq!(r.scans(), 2, "the postponed scan has no record");
    // It is not forgotten either.
    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    let rows: i64 = db.query_row("SELECT COUNT(*) FROM audit WHERE action = 'scan_deferred'", [], |x| x.get(0)).unwrap();
    assert_eq!(rows, 1);
}

/// Under `auto` a scan does not start on a server that is too loaded, and that is not forgotten. `manual` does not look.
#[cfg(debug_assertions)]
#[test]
fn a_scan_does_not_start_on_a_server_that_is_too_loaded() {
    let r = installation("none");
    let idle = r.p("idle").to_string_lossy().into_owned();
    let scan = |preset: &str, args: &[&str]| {
        r.w("etc/imvscan/imvscan.toml", format!("[governor]\npreset = \"{preset}\"\n").as_bytes());
        r.cmd(&[&["scan", &idle], args].concat()).env("IMVSCAN_FAULT", "error:pressure").output().unwrap()
    };
    // The load is a matter of auto only. This scan also makes the database: a postponed one does not.
    assert_eq!(scan("manual", &[]).status.code(), Some(0));
    for args in [&[][..], &["--wait-admission", "1"]] {
        let o = scan("auto", args);
        let e = text(&o.stderr);
        assert_eq!((o.status.code(), o.stdout.len()), (Some(2), 0), "{e}");
        assert!(e.contains("DEFERRED (pressure)") && e.contains("--wait-admission SECONDS"), "{e}");
    }
    assert_eq!(r.scans(), 1);
    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    let detail: String = db.query_row("SELECT detail FROM audit WHERE action = 'scan_deferred'", [], |x| x.get(0)).unwrap();
    let v: Value = serde_json::from_str(&detail).unwrap();
    assert_eq!((&v["reason"], &v["times"]), (&Value::from("pressure"), &Value::from(2)));
}

/// While a scan runs, rules are not compiled or checked and the database is not checked: exit code 2, no result and nothing changed.
/// What only reads a little goes on. After the scan each of them works.
#[test]
fn heavy_jobs_wait_for_a_scan_and_change_nothing_when_it_goes_on() {
    let r = installation("exclusive");
    let idle = r.p("idle").to_string_lossy().into_owned();
    assert_eq!(r.run(&["scan", &idle]).status.code(), Some(0));
    let paths = Paths::resolve(Some(&r.0), false).unwrap();
    let current = || generation::current(&paths).unwrap();
    let (before, kept) = (current(), generation::list(&paths).unwrap());
    let heavy_jobs: [&[&str]; 5] = [
        &["signatures", "compile"],
        &["signatures", "activate", before.as_deref().unwrap()],
        &["signatures", "verify"],
        &["db", "check"],
        &["report", "health", "--full-verify", "--json"],
    ];
    let run = |args: &[&str]| r.cmd(args).env("IMVSCAN_FAULT", "error:short_timeouts").output().unwrap();
    let during = |_: &heavy::Gate| {
        for args in heavy_jobs {
            let o = run(args);
            let e = text(&o.stderr);
            assert_eq!((o.status.code(), o.stdout.len()), (Some(2), 0), "{args:?}: {e}");
            assert!(e.contains("another scan is running") && e.contains("nothing was done"), "{args:?}: {e}");
        }
        assert_eq!((current(), generation::list(&paths).unwrap()), (before.clone(), kept.clone()));
        for args in [&["signatures", "status"][..], &["status", "--json"], &["report", "health", "--json"]] {
            assert!(!run(args).stdout.is_empty(), "{args:?}");
        }
    };
    heavy::run((&paths, &Config::default()), JobKind::MalwareScan, &r.0, Duration::ZERO, &mut |_| (), during).unwrap();
    for args in heavy_jobs {
        let o = run(args);
        assert!(o.status.code() != Some(2) && !o.stdout.is_empty(), "{args:?}: {}", text(&o.stderr));
    }
}

/// The thread that watches the server fails: no scan and no compile goes on without it, and none has a result.
#[cfg(debug_assertions)]
#[test]
fn a_failure_of_the_sampler_is_an_internal_failure_and_never_a_result() {
    let r = installation("exclusive");
    let idle = r.p("idle").to_string_lossy().into_owned();
    assert_eq!(r.run(&["scan", &idle]).status.code(), Some(0));
    let paths = Paths::resolve(Some(&r.0), false).unwrap();
    let state = || (generation::current(&paths).unwrap(), generation::list(&paths).unwrap());
    let before = state();
    for preset in ["manual", "auto"] {
        r.w("etc/imvscan/imvscan.toml", format!("[governor]\npreset = \"{preset}\"\n").as_bytes());
        for args in [&["scan", idle.as_str()][..], &["signatures", "verify"], &["db", "check"]] {
            let from = Instant::now();
            let o = r.cmd(args).env("IMVSCAN_FAULT", "sampler").output().unwrap();
            let e = text(&o.stderr);
            assert_eq!(o.status.code(), Some(4), "{preset} {args:?}: {e}");
            assert!(e.contains("INTERNAL FAILURE") && e.contains("injected fault at sampler"), "{preset} {args:?}: {e}");
            assert!(args[0] != "scan" || o.stdout.is_empty(), "{preset}: a report of a scan that failed");
            assert!(from.elapsed() < Duration::from_secs(60), "{preset} {args:?}: it hung");
        }
    }
    assert!(state() == before);
    assert_eq!(r.run(&["scan", &idle]).status.code(), Some(0), "the next scan is not disturbed");
}

/// What a scan had saved before a worker or the sampler failed is named at once, with the command that shows it.
#[cfg(debug_assertions)]
#[test]
fn findings_saved_before_an_internal_failure_are_named() {
    let r = installation("none");
    let hex: String = b"marker-saved".iter().map(|b| format!("{b:02x}")).collect();
    r.w("etc/imvscan/rules.d/saved.ndb", format!("Test.Saved:0:*:{hex}\n").as_bytes());
    assert!(r.run(&["signatures", "compile"]).status.success());
    // About ten seconds of reading.
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nworkers = 1\n[governor]\nmax_read_mib_per_second = 4\n");
    for i in 0..40 {
        r.w(&format!("found/{i}.txt"), &[b"marker-saved".to_vec(), vec![b'a'; 1 << 20]].concat());
        r.w(&format!("nothing/{i}.txt"), &vec![b'a'; 1 << 20]);
    }
    let scan = |dir: &str, fault: &str| {
        let dir = r.p(dir).to_string_lossy().into_owned();
        let o = r.cmd(&["scan", "--full", &dir]).env("IMVSCAN_FAULT", fault).output().unwrap();
        let e = text(&o.stderr);
        assert_eq!((o.status.code(), o.stdout.len()), (Some(4), 0), "{fault}: {e}");
        assert!(e.contains("INTERNAL FAILURE") && e.contains("injected late fault"), "{fault}: {e}");
        e
    };
    for fault in ["late:worker", "late:sampler"] {
        let e = scan("found", fault);
        let id = e.split("ALERT: scan ").nth(1).and_then(|t| t.split(' ').next()).unwrap_or_else(|| panic!("{fault}: no line: {e}"));
        assert!(e.contains("saved findings in") && e.contains("imvscan report detections"), "{fault}: {e}");
        let o = r.run(&["report", "detections", id]);
        assert!(text(&o.stdout).contains("Test.Saved"), "{fault}: {}{}", text(&o.stdout), text(&o.stderr));
        assert!(!scan("nothing", fault).contains("ALERT"), "{fault}: nothing was found");
    }
}

/// A scan waits for a short job without being asked, and says so.
#[test]
fn a_scan_waits_for_a_compile_that_runs() {
    let r = installation("exclusive");
    let idle = r.p("idle").to_string_lossy().into_owned();
    let paths = Paths::resolve(Some(&r.0), false).unwrap();
    let mut scan = None;
    let compile = |_: &heavy::Gate| {
        let mut c = r.cmd(&["scan", &idle]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        std::thread::sleep(Duration::from_secs(2));
        assert!(c.try_wait().unwrap().is_none(), "it did not wait");
        scan = Some(c);
    };
    heavy::run((&paths, &Config::default()), JobKind::SignatureCompile, &r.0, Duration::ZERO, &mut |_| (), compile).unwrap();
    let o = scan.unwrap().wait_with_output().unwrap();
    let e = text(&o.stderr);
    assert!(o.status.code() == Some(0) && e.contains("signature compile"), "{:?}: {e}", o.status);
}

/// A scan that waits, stopped by a signal: how it ended.
fn stopped(mut c: Command, signal: rustix::process::Signal) -> Output {
    let mut child = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(child.try_wait().unwrap().is_none(), "it did not wait");
    rustix::process::kill_process(rustix::process::Pid::from_child(&child), signal).unwrap();
    let from = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if from.elapsed() > Duration::from_secs(10) {
            child.kill().unwrap();
            panic!("the signal did not end the wait: {}", text(&child.wait_with_output().unwrap().stderr));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn a_signal_ends_every_wait_before_a_scan() {
    use rustix::process::Signal;
    let r = installation("exclusive");
    let idle = r.p("idle").to_string_lossy().into_owned();
    let paths = Paths::resolve(Some(&r.0), false).unwrap();
    let args = ["scan", "--wait-admission", "600", idle.as_str()];
    for signal in [Signal::INT, Signal::TERM] {
        // For the scan that runs; then also before the rules are prepared.
        for prepared in [true, false] {
            if !prepared {
                // No rules are prepared.
                fs::rename(&paths.signatures, r.p("aside")).unwrap();
            }
            let wait = |_: &heavy::Gate| stopped(r.cmd(&args), signal);
            let o = heavy::run((&paths, &Config::default()), JobKind::MalwareScan, &r.0, Duration::ZERO, &mut |_| (), wait).unwrap();
            let e = text(&o.stderr);
            assert_eq!((o.status.code(), o.stdout.len()), (Some(2), 0), "prepared: {prepared}: {e}");
            assert_eq!(e.contains("stopped before the scan started"), !prepared, "{e}");
        }
        let _ = fs::remove_dir_all(&paths.signatures);
        fs::rename(r.p("aside"), &paths.signatures).unwrap();
        assert_eq!(r.run(&["scan", &idle]).status.code(), Some(0), "the next scan is not disturbed");
    }
    // For a calmer server.
    r.w("etc/imvscan/imvscan.toml", b"[governor]\npreset = \"auto\"\n");
    let mut c = r.cmd(&args);
    c.env("IMVSCAN_FAULT", "error:pressure");
    let o = stopped(c, Signal::INT);
    assert_eq!((o.status.code(), o.stdout.len()), (Some(2), 0), "{}", text(&o.stderr));
}

/// Others can work meanwhile: a compile must not wait for a scan that itself waits.
#[test]
fn a_scan_that_waits_for_a_calmer_server_does_not_hold_the_lock() {
    let r = installation("exclusive");
    r.w("etc/imvscan/imvscan.toml", b"[governor]\npreset = \"auto\"\n");
    let paths = Paths::resolve(Some(&r.0), false).unwrap();
    let mut c = r.cmd(&["scan", "--wait-admission", "600"]);
    c.arg(r.p("idle")).env("IMVSCAN_FAULT", "error:pressure").stdout(Stdio::null()).stderr(Stdio::null());
    let mut waiting = c.spawn().unwrap();
    std::thread::sleep(Duration::from_secs(2));
    let still = waiting.try_wait().unwrap().is_none();
    let other = heavy::run((&paths, &Config::default()), JobKind::DbCheck, &r.0, Duration::ZERO, &mut |_| (), |_| ());
    waiting.kill().unwrap();
    waiting.wait().unwrap();
    assert!(still && other.is_ok(), "{:?}", other.err().map(|e| e.to_string()));
}

/// The default, without any setting: one scan at a time. The message names the running scan and the way to wait.
#[test]
fn by_default_a_second_scan_is_deferred_and_told_how_to_wait() {
    let r = installation("none");
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nsparse_hole_base = \"unlimited\"\n");
    let mut first = busy(&r);
    let idle = r.p("idle").to_string_lossy().into_owned();
    let o = r.run(&["scan", &idle]);
    let e = text(&o.stderr);
    assert_eq!((o.status.code(), o.stdout.len()), (Some(2), 0), "{e}");
    assert!(e.contains(&format!("process {}", first.0.id())) && e.contains("--wait-admission SECONDS"), "{e}");
    first.0.kill().unwrap();
    first.0.wait().unwrap();
    let o = r.run(&["scan", &idle]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert_eq!(json(&o)["resources"]["coordination"], serde_json::json!({"mode": "exclusive"}));
}

/// Chosen by the administrator: scans know nothing of each other, and the report says so.
#[test]
fn without_coordination_scans_run_side_by_side() {
    let r = installation("none");
    let _first = busy(&r);
    let o = r.run(&["scan", &r.p("idle").to_string_lossy()]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert_eq!(json(&o)["resources"]["coordination"], serde_json::json!({"mode": "none"}));
    assert!(!r.p("run/imvscan/locks/reader.lock").exists());
}
