// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Governor manual-mode equivalence: scan options, per-file results and report options equal the pre-governor behaviour
// Implements: ADR-072, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — equivalence test design and implementation
// =============================================================================
//! `manual` mode must reproduce the behaviour before the governor existed. The reference
//! is the scan-option construction the scan job used before (its expressions are copied
//! verbatim below as `legacy`); the governed path is the one the scan job uses now. For a
//! matrix of configurations: the values are equal one by one, the results and the expected
//! verdicts of a fixture tree do not depend on the worker count, and the scan job's report
//! carries the same options, counts, result and files. All fixtures are synthetic.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use imvscan::config::{ByteLimit, Config};
use imvscan::engine::{ScanOptions, scan};
use imvscan::filesystem::reader::HoleBudget;
use imvscan::filesystem::walker::WalkOptions;
use imvscan::governor::{Ceilings, Coordination, GovernorHandle, JobBudget, JobClass, LimitPolicy};
use imvscan::platform::CancelToken;
use imvscan::scanjob::{Request, Rules, run};
use imvscan::signatures::load_dir;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Fx(PrivateDir);
impl Fx {
    fn new() -> Self {
        let r = PrivateDir::new("gov-eq");
        // Canonical, so the scan job's root resolution does not change the paths.
        Fx(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
    }
}

const MARKER: &[u8] = b"IMVSCAN-GOV-EQUIVALENCE-MARKER-7f3a";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn md5hex(d: &[u8]) -> String {
    use md5::Digest;
    hex(&md5::Md5::digest(d))
}

/// Tree with clean, pattern-matching, hash-matching, oversized, empty and container files.
fn fixture() -> Fx {
    let fx = Fx::new();
    let hashed = b"hash-matched synthetic content\n".to_vec();
    fx.w("rules/eq.ndb", format!("Synthetic.Gov.Pattern:0:*:{}\n", hex(MARKER)).as_bytes());
    fx.w("rules/eq.hdb", format!("{}:{}:Synthetic.Gov.Hash\n", md5hex(&hashed), hashed.len()).as_bytes());
    fx.w("tree/clean.txt", b"nothing to see here\n");
    fx.w("tree/empty", b"");
    fx.w("tree/sub/match.bin", &[b"prefix-".as_slice(), MARKER, b"-suffix"].concat());
    fx.w("tree/sub/hash.txt", &hashed);
    let mut big = vec![b'a'; 200 * 1024];
    big.extend_from_slice(MARKER);
    fx.w("tree/sub/deeper/big.bin", &big);
    fx.w("tree/archive.gz", &[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03, 1, 2, 3]);
    fx
}

/// The resource values of a scan as the scan job built them before the governor.
struct Legacy {
    workers: usize,
    max_body: usize,
    yara_timeout: Duration,
    hole_budget: Option<HoleBudget>,
}

fn legacy(cfg: &Config) -> Legacy {
    Legacy {
        workers: cfg.scan.workers,
        max_body: cfg.scan.max_body_size,
        yara_timeout: Duration::from_secs(cfg.scan.yara_timeout_s),
        hole_budget: cfg.scan.sparse_hole_base.bytes().map(|base| HoleBudget { base, factor: cfg.scan.sparse_hole_factor }),
    }
}

/// The reference scan: one worker, everything else as configured.
fn sequential(cfg: &Config) -> ScanOptions {
    let mut cfg = cfg.clone();
    cfg.scan.workers = 1;
    ScanOptions {
        walk: WalkOptions { cross_mounts: cfg.scan.cross_mounts, ..Default::default() },
        ..ScanOptions::governed(&JobBudget::manual(&cfg, CancelToken::new()))
    }
}

/// The scan options as the scan job builds them now (manual governor).
fn governed(cfg: &Config, cancel: &CancelToken) -> ScanOptions {
    let g = GovernorHandle::manual(cfg.scan.workers, Ceilings::from_config(cfg)).unwrap();
    let b = g.job_budget(JobClass::Reader, LimitPolicy::from_config(cfg), cancel.clone());
    ScanOptions {
        walk: WalkOptions { cross_mounts: cfg.scan.cross_mounts, ..Default::default() },
        cache: None,
        ..ScanOptions::governed(&b)
    }
}

fn configs() -> Vec<(&'static str, Config)> {
    let mut v = vec![("default", Config::default())];
    let mut c = Config::default();
    c.scan.workers = 1;
    v.push(("one worker", c));
    let mut c = Config::default();
    c.scan.workers = 5;
    c.scan.max_body_size = 64 * 1024;
    v.push(("five workers, small body limit", c));
    let mut c = Config::default();
    c.scan.sparse_hole_base = ByteLimit::Unlimited;
    c.scan.yara_timeout_s = 1;
    c.limits.memory_budget_mib = 768;
    v.push(("unlimited holes, short yara timeout, memory ceiling", c));
    let mut c = Config::default();
    c.scan.sparse_hole_base = ByteLimit::Bytes(0);
    c.scan.sparse_hole_factor = 0;
    c.scan.cross_mounts = true;
    v.push(("zero hole budget, cross mounts", c));
    v
}

fn assert_same_options(name: &str, a: &Legacy, b: &ScanOptions) {
    let p = b.job.policy();
    assert_eq!(a.workers, b.job.grants().workers, "{name}: workers");
    assert_eq!((a.workers, 0), b.job.worker_permits(), "{name}: every worker may run");
    assert_eq!(a.max_body, p.coverage.max_body_size, "{name}: max_body");
    assert_eq!(a.yara_timeout, p.yara_timeout(), "{name}: yara_timeout");
    assert_eq!(a.hole_budget, p.hole_budget(), "{name}: hole_budget");
    assert_eq!((p.job.max_duration_s, p.object.stall_timeout_s), (None, None), "{name}: no time limit unless configured");
    assert!(b.cache.is_none() && b.duplicates.is_none(), "{name}");
}

fn results_json(roots: &[PathBuf], rules: &Path, opts: &ScanOptions) -> String {
    let rs = load_dir(rules).unwrap();
    let mut files = scan(roots, &rs, opts);
    // The scan job does this after the engine: owner names from the local user database.
    imvscan::reporting::details::resolve_owners(&mut files);
    serde_json::to_string(&files).unwrap()
}

#[test]
fn manual_mode_options_equal_the_pre_governor_options() {
    for (name, cfg) in configs() {
        let cancel = CancelToken::new();
        let b = governed(&cfg, &cancel);
        assert_same_options(name, &legacy(&cfg), &b);
        // The caller's token is the job's one stop path.
        cancel.request(15);
        assert_eq!(b.job.cancel().requested(), Some(15), "{name}");
    }
}

#[test]
fn manual_mode_per_file_results_are_identical() {
    let fx = fixture();
    let roots = [fx.p("tree")];
    for (name, cfg) in configs() {
        let cancel = CancelToken::new();
        let before = results_json(&roots, &fx.p("rules"), &sequential(&cfg));
        let after = results_json(&roots, &fx.p("rules"), &governed(&cfg, &cancel));
        assert_eq!(before, after, "{name}");
        // The fixture exercises detections and incomplete coverage, not only clean files.
        assert!(before.contains("Synthetic.Gov.Pattern") && before.contains("Synthetic.Gov.Hash"), "{name}: {before}");
        if cfg.scan.max_body_size < 200 * 1024 {
            assert!(before.contains("size_limit"), "{name}");
        }
    }
}

#[test]
fn manual_mode_scan_job_report_is_identical() {
    let fx = fixture();
    for (name, cfg) in configs() {
        let req = Request {
            paths: None,
            config: &cfg,
            rules: Rules::Dir(&fx.p("rules")),
            roots: vec![fx.p("tree")],
            full: false,
            all_files: true,
            cms: Default::default(),
            baseline: None,
            duplicates: None,
            observations: false,
            php_analysis: false,
            cancel: CancelToken::new(),
            wait_admission: Duration::ZERO,
            say: |_| (),
            progress: None,
        };
        let out = run(req).unwrap();
        let r = serde_json::to_value(&out.report).unwrap();
        // Report options exactly as the pre-governor scan job wrote them.
        let legacy_options = serde_json::json!({
            "workers": cfg.scan.workers, "max_body_size": cfg.scan.max_body_size, "yara_timeout_s": cfg.scan.yara_timeout_s,
            "cross_mounts": cfg.scan.cross_mounts, "profile": "default", "mode": "rules-dir",
            "sparse_hole_base": cfg.scan.sparse_hole_base, "sparse_hole_factor": cfg.scan.sparse_hole_factor,
            "generation": null, "incremental": false, "full": false,
            // Added since: the report says whether the PHP analysis ran.
            "php_analysis": false,
        });
        assert_eq!(r["options"], legacy_options, "{name}");
        // The report has the keys it had before and `resources`.
        assert_eq!((out.report.resources.workers, out.report.resources.max_duration_s), (cfg.scan.workers, None), "{name}");
        assert_eq!(out.report.resources.coordination, Coordination::None, "{name}: a scan without an installation shares nothing");
        let mut keys: Vec<_> = r.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        let mut want = vec![
            "build",
            "completed_at",
            "complete",
            "counts",
            "detection_coverage",
            "detection_groups",
            "exit_code",
            "files",
            "metrics",
            "options",
            "overview",
            "resources",
            "result",
            "roots",
            "rule_coverage",
            "rules",
            "scan_id",
            "schema_version",
            "scope_coverage",
            "signatures",
            "started_at",
            "summary",
        ];
        if r.get("roots_given").is_some() {
            want.push("roots_given");
        }
        want.sort();
        assert_eq!(keys, want, "{name}");
        // Same files as an engine run with one worker.
        let legacy_files = results_json(&[fx.p("tree")], &fx.p("rules"), &sequential(&cfg));
        assert_eq!(serde_json::to_string(&r["files"]).unwrap(), legacy_files, "{name}");
        assert_eq!(r["complete"], true, "{name}");
        assert_eq!(out.exit_code, 1, "{name}: detections");
    }
}
