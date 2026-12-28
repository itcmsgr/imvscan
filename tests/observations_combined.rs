// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Observations together with logical signatures, PHP analysis, CMS integrity and the limits of the resource governor: same verdict, same limits, bounded memory
// Implements: ADR-014, ADR-038, ADR-072, SEC-001, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — combined tests with synthetic files
// =============================================================================
//! What a scan with observations has in common with one without: the verdict of every rule, the
//! limits of the job and what it reads. Synthetic harmless files in a portable root.

use std::fs::{self, File};
use std::process::Command;
use std::time::Duration;

use imvscan::config::Config;
use imvscan::engine::{ScanOptions, scan};
use imvscan::governor::{Ceilings, FakeClock, GovernorHandle, JobBudget, JobClass, LimitPolicy, NoTelemetry, Preset, StopReason};
use imvscan::intel::context::{Context, LIMITS, report};
use imvscan::model::{FileResult, Reason, Verdict};
use imvscan::platform::CancelToken;
use imvscan::signatures::{RuleSet, load_dir};
use serde_json::Value;

#[path = "support/cms_job.rs"]
mod cms_job;
#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const CODE: &[u8] = b"<?php echo date('Y');\n";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Root(PrivateDir);
impl Root {
    /// A root with one logical signature that needs two texts and the absence of a third.
    fn new() -> Self {
        let r = PrivateDir::new("obsc");
        fs::create_dir_all(r.join("tree")).unwrap();
        let r = Root(r);
        let rule = format!(
            "Test.Logical;Engine:51-255,Target:0;0&1&(2=0);{};{};{}\n",
            hex(b"first-marker"),
            hex(b"second-marker"),
            hex(b"never-with-this")
        );
        for dir in ["rules", "etc/imvscan/rules.d"] {
            r.w(&format!("{dir}/local.ldb"), rule.as_bytes());
        }
        r
    }
    fn w(&self, rel: &str, d: &[u8]) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        // A reference that others can write is refused, whatever the umask of the test is.
        for d in p.ancestors().skip(1).take_while(|d| *d != &*self.0) {
            fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    }
    fn rules(&self) -> RuleSet {
        load_dir(&self.0.join("rules")).unwrap()
    }
    fn run(&self, args: &[&str]) -> (i32, Vec<u8>, String) {
        if args.contains(&"--cms-reference") {
            let (code, v) = cms_job::run(&self.0, args).unwrap();
            return (code, serde_json::to_vec(&v).unwrap(), String::new());
        }
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1").env_remove("IMVSCAN_FAULT").arg("--root").arg(&self.0).args(args);
        let o = c.output().unwrap();
        (o.status.code().unwrap_or(-1), o.stdout, String::from_utf8_lossy(&o.stderr).into_owned())
    }
    /// The same scan of the tree without and with observations: exit codes and reports.
    fn both(&self, extra: &[&str]) -> [(i32, Value); 2] {
        self.pair(&["--observations"], extra)
    }
    /// The same scan of the tree without and with these switches.
    fn pair(&self, switches: &[&str], extra: &[&str]) -> [(i32, Value); 2] {
        let (tree, rules) = (self.0.join("tree"), self.0.join("rules"));
        [&[], switches].map(|o| {
            let mut a = vec!["scan", "--format", "json", "--all", "--rules", rules.to_str().unwrap()];
            a.extend(o);
            a.extend(extra);
            a.push(tree.to_str().unwrap());
            let (c, out, err) = self.run(&a);
            (c, serde_json::from_slice(&out).unwrap_or_else(|_| panic!("no report: {err}")))
        })
    }
}

/// Everything that says what the scan found and covered is the same.
fn same_verdict([off, on]: &[(i32, Value); 2]) {
    assert_eq!(off.0, on.0, "exit code");
    assert!(off.1.get("observations").is_none() && on.1["observations"].is_object());
    for k in [
        "result",
        "exit_code",
        "complete",
        "counts",
        "files",
        "detection_groups",
        "scope_coverage",
        "detection_coverage",
        "rule_coverage",
        "options",
    ] {
        assert_eq!(off.1[k], on.1[k], "{k}");
    }
}

fn mixed(r: &Root) {
    let both = [&b"<?php echo 'first-marker second-marker';"[..], b" // never-with-this"];
    r.w("tree/a/public_html/uploads/bad.php", both[0]);
    r.w("tree/a/public_html/uploads/half.php", b"<?php echo 'first-marker';");
    r.w("tree/a/public_html/uploads/excluded.php", &both.concat());
    r.w("tree/a/public_html/images/bad.png", both[0]);
    r.w("tree/a/public_html/lib/bad.php", both[0]);
    r.w("tree/a/public_html/lib/clean.php", CODE);
}

#[test]
fn a_logical_signature_decides_alone_and_observations_stand_beside_it() {
    let r = Root::new();
    mixed(&r);
    let s = r.both(&[]);
    same_verdict(&s);
    let (code, v) = &s[1];
    assert_eq!((*code, v["counts"]["files_detected"].as_u64()), (1, Some(3)), "{v:#}");
    let name = |p: &Value| p["path"].as_str().unwrap().split_once("public_html/").unwrap().1.to_string();
    let mut found: Vec<String> = v["files"].as_array().unwrap().iter().filter(|f| f["findings"].is_array()).map(name).collect();
    found.sort();
    assert_eq!(found, ["images/bad.png", "lib/bad.php", "uploads/bad.php"]);
    let observed: Vec<(String, bool, bool)> = v["observations"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (name(f), f["detected"].as_bool().unwrap(), f["detected_in_same_directory"].as_bool().unwrap()))
        .collect();
    let want = [
        ("images/bad.png", true, false),
        ("uploads/bad.php", true, false),
        // A part of a logical signature, or one that its condition excludes, is no detection.
        ("uploads/excluded.php", false, true),
        ("uploads/half.php", false, true),
    ];
    assert_eq!(observed, want.map(|(p, a, b)| (p.to_string(), a, b)));
    // Without any detection the files stay observed and the exit code stays 0.
    for f in ["uploads/bad.php", "images/bad.png", "lib/bad.php"] {
        fs::remove_file(r.0.join("tree/a/public_html").join(f)).unwrap();
    }
    let s = r.both(&[]);
    same_verdict(&s);
    assert_eq!((s[1].0, s[1].1["observations"]["files_observed"].as_u64()), (0, Some(2)));
}

/// A job on a clock that moves by this step at every reading.
fn job(workers: usize, step: Duration, set: impl Fn(&mut LimitPolicy)) -> JobBudget {
    let clock = FakeClock::new();
    clock.step_per_reading(step);
    let g = GovernorHandle::with_clock(Preset::Manual, workers, Ceilings::default(), Box::new(NoTelemetry), clock.clock()).unwrap();
    let mut p = LimitPolicy::from_config(&Config::default());
    set(&mut p);
    g.job_budget(JobClass::Reader, p, CancelToken::new())
}

fn files(r: &Root, rules: &RuleSet, job: &JobBudget, observations: bool) -> Vec<FileResult> {
    scan(&[r.0.join("tree")], rules, &ScanOptions { observations, ..ScanOptions::governed(job) })
}

fn verdicts(files: &[FileResult]) -> String {
    serde_json::to_string(files).unwrap()
}

#[test]
fn observations_do_not_depend_on_workers_or_permits() {
    let r = Root::new();
    mixed(&r);
    for i in 0..200 {
        r.w(&format!("tree/s{}/public_html/uploads/{i}.php", i % 7), format!("<?php echo {};", i % 11).as_bytes());
    }
    let rules = r.rules();
    let plain = verdicts(&files(&r, &rules, &job(1, Duration::ZERO, |_| ()), false));
    let mut first = None;
    for (workers, permits) in [(1, 1), (4, 1), (4, 3), (8, 8)] {
        let j = job(workers, Duration::ZERO, |_| ());
        j.set_worker_permits(permits);
        let f = files(&r, &rules, &j, true);
        assert_eq!(verdicts(&f), plain, "{workers} {permits}");
        let o = serde_json::to_value(report(&f, Default::default(), false)).unwrap();
        assert_eq!((o["files_observed"].as_u64(), o["complete"].as_bool()), (Some(204), Some(true)));
        assert_eq!(first.get_or_insert_with(|| o.clone()), &o, "{workers} {permits}");
    }
}

/// The time limit can pass at any point: what was not looked at is not claimed, what was observed is
/// what a whole scan observes, and the files are as incomplete as without observations.
#[test]
fn a_deadline_at_any_point_leaves_no_complete_observations() {
    let r = Root::new();
    mixed(&r);
    for i in 0..60 {
        r.w(&format!("tree/b/public_html/uploads/{i}.php"), CODE);
    }
    let rules = r.rules();
    let whole = files(&r, &rules, &job(1, Duration::ZERO, |_| ()), true);
    let (mut stopped, mut finished) = (0, 0);
    for readings in [1, 5, 20, 60, 120, 200, 300, 1_000_000_000] {
        let j = job(2, Duration::from_nanos(1_000_000_000 / readings), |p| p.job.max_duration_s = Some(1));
        let f = files(&r, &rules, &j, true);
        let stop = j.cancel().stop_reason();
        let o = report(&f, Default::default(), stop.is_some());
        assert_eq!(o.complete, stop.is_none(), "{readings}");
        for x in &f {
            let full = whole.iter().find(|w| w.path == x.path).unwrap();
            assert!(x.context == full.context || x.context == Context::NotExamined, "{readings}: {x:?}");
            assert!(verdicts(std::slice::from_ref(x)) == verdicts(std::slice::from_ref(full)) || x.is_incomplete(), "{x:?}");
        }
        match stop {
            None => finished += 1,
            Some(s) => {
                assert_eq!(s, StopReason::Deadline);
                stopped += 1;
            }
        }
    }
    assert!(stopped >= 3 && finished >= 1, "{stopped} {finished}");
}

#[test]
fn a_file_over_its_own_time_limit_is_incomplete_with_and_without_observations() {
    let r = Root::new();
    mixed(&r);
    let rules = r.rules();
    for observations in [false, true] {
        let j = job(1, Duration::from_secs(1), |p| p.object.stall_timeout_s = Some(1));
        let f = files(&r, &rules, &j, observations);
        assert_eq!(j.cancel().stop_reason(), None, "a slow file does not stop the job");
        assert_eq!(f.len(), 6);
        for f in &f {
            assert!(f.is_incomplete() && f.reasons == [Reason::StalledTimeout] && f.verdict != Verdict::NoMatch, "{f:?}");
        }
    }
}

#[test]
fn the_time_limit_of_a_real_scan_gives_the_same_result_and_exit_code() {
    let r = Root::new();
    r.w("tree/a/public_html/uploads/x.php", CODE);
    r.w("rules/wild.hsb", format!("{}:*:Test.Wild:73\n", "ab".repeat(32)).as_bytes());
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nsparse_hole_base = \"unlimited\"\n");
    // Takes minutes to hash (a hole, no reading).
    File::create(r.0.join("tree/a/public_html/uploads/zz.php")).unwrap().set_len(64 << 30).unwrap();
    // On a slow disk a short limit can pass before the large file is opened: then a longer one is taken.
    let s = ["2", "4", "8", "16", "32"]
        .into_iter()
        .map(|limit| r.both(&["--workers", "1", "--max-duration", limit]))
        .inspect(|s| {
            for (code, v) in s {
                assert_eq!(
                    (*code, v["result"].as_str(), v["interrupted"]["reason"].as_str()),
                    (2, Some("INCOMPLETE"), Some("deadline")),
                    "{v:#}"
                );
            }
        })
        .find(|s| s.iter().all(|(_, v)| v["counts"]["incomplete_by_reason"]["hash_incomplete"] == 1))
        .expect("no limit ended both scans while they hashed the large file");
    for (_, v) in &s {
        assert_eq!(v["counts"]["incomplete_by_reason"]["deadline_reached"], 1);
    }
    let o = &s[1].1["observations"];
    assert_eq!((o["complete"].as_bool(), o["files_not_fully_read"].as_u64()), (Some(false), Some(1)), "{o:#}");
    assert_eq!(o["files_observed"], 1);
}

/// Observations get no memory of their own and change no limit of the job.
#[test]
fn the_memory_limits_are_the_same_and_what_is_kept_is_bounded() {
    // One word and a tag per file that has nothing to report.
    assert!(size_of::<Context>() <= 16, "{}", size_of::<Context>());
    assert_eq!((LIMITS.files, LIMITS.places, LIMITS.directories, LIMITS.contents, LIMITS.sites), (1000, 100_000, 10_000, 100, 20));
    let r = Root::new();
    for i in 0..1500 {
        r.w(&format!("tree/a/public_html/uploads/{i}.php"), format!("<?php echo {i};").as_bytes());
    }
    r.w("tree/a/public_html/uploads/large.php", &[CODE, &[b' '; 9000][..]].concat());
    let s = r.both(&["--workers", "2", "--max-body-size", "8192"]);
    same_verdict(&s);
    let [(_, off), (_, on)] = &s;
    for k in ["workers", "limits", "max_duration_s", "coordination"] {
        assert_eq!(off["resources"][k], on["resources"][k], "{k}");
    }
    assert_eq!(off["metrics"]["bytes_read"], on["metrics"]["bytes_read"]);
    let o = &on["observations"];
    assert_eq!(
        (o["files"].as_array().unwrap().len(), o["files_omitted"].as_u64(), o["files_not_fully_read"].as_u64()),
        (1000, Some(500), Some(1))
    );
    let peak = |v: &Value| v["metrics"]["peak_rss_bytes"].as_u64();
    if let (Some(off), Some(on)) = (peak(off), peak(on)) {
        assert!(on <= off + (16 << 20), "peak memory {off} without and {on} with observations");
    }
}

/// Rules that are too large for the administrator's memory budget are not activated, so no scan
/// runs with them, with observations or without.
#[test]
fn the_memory_budget_refuses_the_same_scan_with_observations() {
    let r = Root::new();
    mixed(&r);
    let tree = r.0.join("tree");
    let scan = |extra: &[&str]| r.run(&[&["scan", "--format", "json"], extra, &[tree.to_str().unwrap()]].concat());
    r.w("etc/imvscan/imvscan.toml", b"[limits]\nmemory_budget_mib = 1\n");
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert!(c != 0 && e.contains("memory_budget_mib = 1"), "{c} {e}");
    let (off, on) = (scan(&[]), scan(&["--observations"]));
    assert_eq!((off.0, on.0), (3, 3));
    assert!(off.1.is_empty() && on.1.is_empty() && off.2 == on.2, "{} {}", off.2, on.2);
    r.w("etc/imvscan/imvscan.toml", b"");
    assert_eq!(r.run(&["signatures", "compile"]).0, 0);
    assert_eq!((scan(&["--full"]).0, scan(&["--full", "--observations"]).0), (1, 1), "without a budget both run");
}

/// A small WordPress with one changed, one missing and one additional file, its official release
/// outside of the scanned tree, and PHP code that runs data from a request. The switches for the
/// information; the PHP analysis is part of every scan.
fn site(r: &Root) -> [String; 3] {
    for (dir, theirs) in [("ref/wordpress", true), ("tree/w/public_html", false)] {
        r.w(&format!("{dir}/index.php"), b"<?php // front");
        r.w(
            &format!("{dir}/wp-includes/version.php"),
            b"<?php
$wp_version = '6.5.2';
",
        );
        r.w(
            &format!("{dir}/wp-includes/load.php"),
            if theirs { b"<?php // load" } else { b"<?php eval($_POST['x']); // first-marker second-marker" },
        );
        r.w(&format!("{dir}/wp-admin/{}.php", if theirs { "about" } else { "more" }), b"<?php // page");
    }
    r.w("tree/w/public_html/wp-content/uploads/run.php", b"<?php system($_GET['c']);");
    ["--observations", "--cms-reference", r.0.join("ref").to_str().unwrap()].map(str::to_string)
}

/// Blocks of the switches.
const BLOCKS: [&str; 2] = ["observations", "cms_integrity"];
/// And the one that every scan has.
const ALL: [&str; 3] = ["observations", "php_analysis", "cms_integrity"];

/// Observations and CMS integrity beside the PHP analysis: each has something to say, and what the
/// scan found (also the suspicious files) and covered, its exit code, its limits and what it read are
/// those of a scan without the two switches.
#[test]
fn all_information_together_leaves_the_result_as_it_is() {
    let r = Root::new();
    mixed(&r);
    let switches = site(&r);
    let switches = switches.each_ref().map(String::as_str);
    let check = |extra: &[&str], code: i32, detected: u64| {
        let s = r.pair(&switches, extra);
        same_verdict(&s);
        let [(_, off), (c, on)] = &s;
        assert_eq!((*c, on["counts"]["files_detected"].as_u64()), (code, Some(detected)), "{extra:?} {:#}", on["counts"]);
        for k in ["workers", "limits", "max_duration_s", "coordination"] {
            assert_eq!(off["resources"][k], on["resources"][k], "{k}");
        }
        assert_eq!(off["metrics"]["bytes_read"], on["metrics"]["bytes_read"]);
        assert_eq!(off["php_analysis"], on["php_analysis"]);
        for k in BLOCKS {
            assert!(off.get(k).is_none() && on[k].is_object(), "{k}");
        }
        let a = &on["cms_integrity"]["applications"][0];
        let n = ["files_modified", "files_missing", "files_unexpected"].map(|k| a[k].as_u64());
        assert_eq!((a["integrity"].as_str(), n), (Some("MODIFIED"), [Some(1); 3]), "{a:#}");
        on.clone()
    };
    let v = check(&[], 1, 4);
    assert_eq!((v["observations"]["files_observed"].as_u64(), v["php_analysis"]["files_observed"].as_u64()), (Some(5), Some(2)));
    assert_eq!(v["counts"]["files_suspicious"], 1, "the other file with such code is detected");
    assert!(ALL.iter().all(|k| v[k]["complete"] == true));
    // Files over the size limit: the scan is as incomplete as without the switches.
    check(&["--max-body-size", "20"], 2, 0);
    // No rule matches and everything is read: the suspicious code alone decides, and without that
    // analysis the exit code is 0, whatever the two switches report.
    fs::remove_file(r.0.join("rules/local.ldb")).unwrap();
    r.w("rules/local.ndb", format!("Test.Other:0:*:{}\n", hex(b"not in the tree")).as_bytes());
    let v = check(&[], 1, 0);
    assert_eq!((v["result"].as_str(), v["counts"]["files_suspicious"].as_u64()), (Some("SUSPICIOUS"), Some(2)));
    check(&["--no-php-analysis"], 0, 0);
}

/// Integrity and detection are two dimensions. A file that equals the official release keeps its rule
/// match or its strong finding, and a file that differs from it gets neither.
#[test]
fn a_reference_never_changes_the_detection_status() {
    let r = Root::new();
    let switches = site(&r);
    let switches = switches.each_ref().map(String::as_str);
    for dir in ["ref/wordpress", "tree/w/public_html"] {
        r.w(&format!("{dir}/wp-admin/runs.php"), b"<?php eval($_POST['x']);");
        r.w(&format!("{dir}/wp-admin/marked.php"), b"<?php // first-marker second-marker");
    }
    let s = r.pair(&switches, &[]);
    same_verdict(&s);
    let v = &s[1].1;
    let verdict = |name: &str| {
        let f = v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with(name));
        f.map_or(Value::Null, |f| f["verdict"].clone())
    };
    let got = ["runs.php", "marked.php", "more.php"].map(verdict);
    assert_eq!(got, ["SUSPICIOUS", "DETECTED", "NO_MATCH"].map(Value::from));
    let status = &v["counts"]["detection_status"];
    let sum: u64 = status.as_object().unwrap().values().map(|n| n.as_u64().unwrap()).sum();
    assert_eq!(
        (&status["detected"], &status["suspicious"], sum),
        (&2.into(), &2.into(), v["counts"]["files_discovered"].as_u64().unwrap())
    );
}

/// The time limit ends such a scan as it ends every other one, and none of the blocks calls itself complete.
#[test]
fn the_time_limit_holds_with_all_information_together() {
    let r = Root::new();
    let switches = site(&r);
    // The real command, for its settings and its memory: it refuses a reference of the owner of the site.
    let switches = [&*switches[0], "--cms-integrity"];
    r.w("rules/wild.hsb", format!("{}:*:Test.Wild:73\n", "ab".repeat(32)).as_bytes());
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nsparse_hole_base = \"unlimited\"\n");
    // Takes minutes to hash (a hole, no reading).
    File::create(r.0.join("tree/w/public_html/zz.php")).unwrap().set_len(64 << 30).unwrap();
    let t0 = std::time::Instant::now();
    let s = r.pair(&switches, &["--workers", "1", "--max-duration", "2"]);
    // Only a bound against a scan that ignores its limit: hashing the file alone takes longer.
    assert!(t0.elapsed() < Duration::from_secs(30), "{:?}", t0.elapsed());
    for (code, v) in &s {
        assert_eq!((v["interrupted"]["reason"].as_str(), v["complete"].as_bool()), (Some("deadline"), Some(false)), "{v:#}");
        assert_eq!(*code, if v["summary"]["files_to_review"] == 0 { 2 } else { 1 });
    }
    for k in ALL {
        assert_eq!(s[1].1[k]["complete"], false, "{k}");
    }
}

/// The three together keep the memory limit of the analysis, and the administrator's budget still counts.
#[test]
fn the_memory_limits_hold_with_all_information_together() {
    let r = Root::new();
    let switches = site(&r);
    // The real command, for its settings and its memory: it refuses a reference of the owner of the site.
    let switches = [&*switches[0], "--cms-integrity"];
    for i in 0..1500 {
        r.w(&format!("tree/w/public_html/wp-content/uploads/{i}.php"), format!("<?php eval($_POST['{i}']);").as_bytes());
    }
    let s = r.pair(&switches, &["--workers", "4"]);
    same_verdict(&s);
    let peak = |v: &Value| v["metrics"]["peak_rss_bytes"].as_u64();
    if let (Some(off), Some(on)) = (peak(&s[0].1), peak(&s[1].1)) {
        let more = (16 << 20) + 4 * imvscan::intel::php::MEMORY_PER_WORKER;
        assert!(on <= off + more, "peak memory {off} without and {on} with the three");
    }
    let (c, out, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let rules = serde_json::from_slice::<Value>(&out).unwrap()["load_peak_rss_bytes"].as_u64().unwrap().div_ceil(1 << 20);
    // At the default limit of 8 MiB, with the analysis.
    let need = rules + imvscan::scanjob::memory_need(0, 4, 8 << 20, true) / (1 << 20);
    let tree = r.0.join("tree");
    for (budget, want) in [(need - 1, 3), (need, 1)] {
        r.w("etc/imvscan/imvscan.toml", format!("[limits]\nmemory_budget_mib = {budget}\n").as_bytes());
        let (c, _, e) = r.run(&[&["scan", "--full", "--workers", "4"], &switches[..], &[tree.to_str().unwrap()]].concat());
        assert_eq!(c, want, "{budget} MiB: {e}");
    }
}
