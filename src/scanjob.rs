// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Scan job: single producer of the canonical scan report, persistence, completion, failure or interruption record, retention and metrics publication
// Implements: ADR-044, ADR-045, ADR-046, R39, ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — scan-job ordering, atomic report persistence and recovery implementation
// Assisted-by: Claude Code (Anthropic) — failed-job recording and failure guard implementation
// Assisted-by: Claude Code (Anthropic) — interrupted-job recording with partial report
// Assisted-by: Claude Code (Anthropic) — recorded scan policy for scan comparison
// Assisted-by: Claude Code (Anthropic) — automatic migration notice
// Assisted-by: Claude Code (Anthropic) — job resources from the manual-mode governor
// Assisted-by: Claude Code (Anthropic) — exit code of an unrecorded result, administrator summary and groups
// =============================================================================
//! The scan job: the single producer of a canonical `ScanReport` (ADR-044).
//!
//! Order (stateful, generation mode):
//! 1. recover interrupted jobs; insert the `running` scan record;
//! 2. scan (incremental cache if enabled);
//! 3. build the canonical report once; every output (stdout JSON/human, the
//!    persisted report, the database record, metrics) derives from it;
//! 4. stage the persisted report atomically under a hidden name (`reports/.<scan_id>.json.pending`);
//! 5. one transaction: cache, completion record, counters; then publish the staged report
//!    as `reports/<scan_id>.json` (rename);
//! 6. retention (records + report files; counters untouched); metrics snapshot.
//!
//! A configuration or internal error after (1) — including a panic, which unwinds
//! through the `FailGuard` — marks the record `failed` with a reason (and publishes
//! metrics); a process that dies without running any code (SIGKILL, power loss) leaves
//! it `running` → later `interrupted`. Neither is ever `complete`. Detections are a
//! result of a completed job, never a failure.
//! A crash before (5) leaves the record `running` → later `interrupted`; never `complete`, and
//! never a published report (P3-SC-01: the report is only published after the commit). A crash
//! between the commit and the rename leaves a `complete` record with a staged report; the next
//! stateful run publishes it (`settle_staged_reports`).
//! Development mode (`--rules DIR`) is stateless: no record, no cache, no persisted report.
//!
//! Cooperative cancellation (`Request::cancel`, set by the CLI on SIGINT/SIGTERM): no new
//! file is discovered or started, files in progress finish, and the job ends with the files
//! scanned so far: result DETECTED or INCOMPLETE (never COMPLETE_NO_MATCH), `complete:
//! false`, a persisted partial report `reports/<scan_id>.partial.json` and an `interrupted`
//! record with the partial counts (one transaction, `scans_interrupted_total`). Partial
//! results are never cached, never published as `<scan_id>.json` and never counted as a
//! completed scan. A cancellation requested after the scan phase does not change a job
//! that is already finishing.

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use crate::config::Config;
use crate::engine::{ScanOptions, cache, scan_all};
use crate::filesystem::walker::{WalkOptions, pseudo_root};
use crate::platform::paths::Paths;
use crate::platform::{CancelToken, failure, rfc3339_utc};
use crate::reporting::details::resolve_owners;
use crate::reporting::operator::{Facts, groups, overview};
use crate::reporting::{
    EXIT_DETECTED, EXIT_INTERNAL, Interrupted, REPORT_SCHEMA_VERSION, ScanReport, StateUnavailable, Timing, active_rules, build_info,
    counts, detection_coverage, exit_code, exit_code_unrecorded, metrics, rule_coverage, rule_summary, scope_coverage, select_files,
    signatures, summary,
};
use crate::signatures::{RuleSet, load_dir};
use crate::state::Db;
use crate::state::jobs::{CacheStats, Completion, Interruption};

pub enum Rules<'a> {
    Dir(&'a Path),
    Generation(Option<&'a str>),
}

pub struct Request<'a> {
    pub paths: Option<&'a Paths>,
    pub config: &'a Config,
    pub rules: Rules<'a>,
    pub roots: Vec<PathBuf>,
    /// `--full`: ignore cached results (fresh results are still stored).
    pub full: bool,
    pub all_files: bool,
    /// Also report exact duplicate files (`--duplicates`).
    pub duplicates: Option<crate::intel::duplicates::Options>,
    /// Cooperative cancellation (see the module documentation).
    pub cancel: CancelToken,
}

pub struct Outcome {
    pub report: ScanReport,
    /// Exit code of the process, after state handling: EXIT_INTERNAL when the result could not be
    /// recorded (no detection). Always equal to `report.exit_code`.
    pub exit_code: i32,
    pub report_path: Option<PathBuf>,
    pub cache: Option<CacheStats>,
    pub notices: Vec<String>,
    /// Operational failures that did not change the security result (D2): e.g. a detection
    /// whose report or record could not be persisted keeps exit 1, and the failure is reported
    /// here, separately, for stderr / the service journal. A failed database cannot be relied
    /// on to record its own failure.
    pub operational_failures: Vec<String>,
}

/// A scan job that produced no result. `operational` (D2): true = internal or operational
/// I/O failure (exit 4); false = configuration, argument or prerequisite error (exit 3).
#[derive(Debug)]
pub struct JobError {
    pub message: String,
    pub operational: bool,
}
impl std::fmt::Display for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl JobError {
    fn config(message: impl Into<String>) -> Self {
        JobError { message: message.into(), operational: false }
    }
    fn operational(message: impl Into<String>) -> Self {
        JobError { message: message.into(), operational: true }
    }
}

/// Rule loading: a missing, invalid or ineligible rule source is a prerequisite error.
fn err(e: impl std::fmt::Display) -> JobError {
    JobError::config(e.to_string())
}

/// State database: prerequisite (newer schema, migration refused) → 3; anything else (including
/// a failed, rolled-back migration) → 4.
fn state_err(e: crate::state::StateError) -> JobError {
    JobError { operational: !e.prerequisite, message: e.message }
}

/// Settings with which every scan is refused (also asked by `doctor`).
pub fn check_settings(cfg: &crate::config::Config) -> Result<(), JobError> {
    if cfg.scan.workers == 0 || cfg.scan.max_body_size == 0 {
        return Err(JobError::config("scan.workers and scan.max_body_size must be > 0"));
    }
    Ok(())
}

/// Refuses resolved roots of which one lies on a pseudo filesystem (also asked by `doctor`).
pub fn refuse_pseudo_roots(roots: &[PathBuf]) -> Result<(), JobError> {
    match roots.iter().find_map(|r| pseudo_root(r).map(|fs| (r, fs))) {
        Some((root, fs)) => Err(JobError::config(format!(
            "refusing to scan: {} is on a pseudo filesystem ({fs}), which holds kernel interfaces, not stored files",
            root.display()
        ))),
        None => Ok(()),
    }
}

pub fn run(req: Request<'_>) -> Result<Outcome, JobError> {
    let cfg = req.config;
    check_settings(cfg)?;
    if req.roots.is_empty() {
        return Err(JobError::config("no scan paths given and scan.roots is empty"));
    }
    let started = SystemTime::now();
    let started_unix = started.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let scan_id = format!("SCAN-{}-{}", started_unix.as_millis(), std::process::id());
    let t0 = Instant::now();
    let mut notices = Vec::new();

    let (rs, manifest, mode): (RuleSet, Option<crate::generation::GenManifest>, String) = match req.rules {
        Rules::Dir(d) => (load_dir(d).map_err(err)?, None, "rules-dir".into()),
        Rules::Generation(id) => {
            let p = req.paths.ok_or_else(|| JobError::config("generation mode needs resolved paths"))?;
            let (r, m) = crate::generation::load(p, id).map_err(err)?;
            (r, Some(m), serde_json::to_value(p.mode).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default())
        }
    };
    let load_ms = t0.elapsed().as_millis() as u64;
    // A rule set with no executable rule can only ever produce a clean result without having
    // run any detection logic: refuse it before any scan record exists (a prerequisite error).
    if active_rules(&rs) == 0 {
        let rc = rule_coverage(&rs);
        return Err(JobError::config(format!(
            "refusing to scan: the rule set has no executable rule ({} received: {} unsupported, {} invalid, {} suppressed); \
             a scan without detection logic cannot produce a result",
            rc.rules_received, rc.rules_unsupported, rc.rules_invalid, rc.rules_suppressed
        )));
    }
    failure::fault_point("after_load");

    // State only in generation mode with state enabled.
    let stateful = manifest.is_some() && cfg.state.enabled;
    let p = req.paths;
    let (roots, roots_given) = resolve_roots(&req.roots);
    let root_strs: Vec<String> = roots.iter().map(|r| r.to_string_lossy().into_owned()).collect();
    // A root on a pseudo filesystem holds no stored files to scan: refused before any scan
    // record exists (an argument error), so it can never look like a scanned scope.
    refuse_pseudo_roots(&roots)?;

    let mut db = None;
    // A damaged state database (empty, not SQLite, corrupt, foreign) never prevents detection:
    // the job runs without state (no cache, no record, no persisted report) and says so. Other
    // state failures (unwritable, busy beyond the timeout, prerequisite) still stop the job.
    let mut state_unavailable = None;
    if stateful && let Some(p) = p {
        let open = |notices: &mut Vec<String>| -> Result<Db, crate::state::StateError> {
            let mut d = Db::open(&p.db_file())?;
            if let Some(m) = &d.migration {
                notices.push(format!(
                    "state database migrated from schema v{} to v{}; backup of the previous database: {}",
                    m.from, m.to, m.backup
                ));
            }
            let rec = d.recover_interrupted()?;
            // G-02: a recovered scan never completed, so any report file it published is not backed
            // by a completion record; remove it (only ever inside this mode's reports directory).
            for id in &rec {
                let _ = std::fs::remove_file(p.reports.join(format!("{id}.json")));
                // A partial report written just before the process died, never linked to a record.
                let _ = std::fs::remove_file(partial_report(&p.reports, id));
            }
            settle_staged_reports(&p.reports, &d, notices);
            if !rec.is_empty() {
                notices.push(format!("recovered {} interrupted scan record(s): {}", rec.len(), rec.join(", ")));
            }
            d.begin_scan(
                &scan_id,
                &rfc3339_utc(started),
                started_unix.as_secs() as i64,
                manifest.as_ref().map(|m| m.id.as_str()),
                &mode,
                &root_strs,
            )?;
            Ok(d)
        };
        match open(&mut notices) {
            Ok(d) => db = Some(d),
            Err(e) if e.damaged => state_unavailable = Some(e.message),
            Err(e) => return Err(state_err(e)),
        }
    }
    // From here on the job has a `running` record: any way out other than the completion
    // transaction must record it as `failed`.
    let mut guard = FailGuard { paths: p.filter(|_| db.is_some()), metrics: &cfg.metrics, id: scan_id.clone() };
    // Resources come from the governor (manual mode: the configured worker count, no
    // adaptation) and the job's fixed limit policy; the job's token is its one stop path.
    let governor = crate::governor::GovernorHandle::manual(cfg.scan.workers, crate::governor::Ceilings::from_config(cfg))
        .map_err(|e| JobError::config(e.to_string()))?;
    let budget = governor.job_budget(crate::governor::JobClass::Reader, crate::governor::LimitPolicy::from_config(cfg), req.cancel.clone());
    let policy = budget.policy();
    let fps = manifest.as_ref().map(|m| crate::generation::fingerprints(m, policy.coverage.max_body_size));
    let cache_ctx = match (&db, p, &fps) {
        (Some(_), Some(p), Some(f)) if cfg.scan.incremental => Some(cache::CacheCtx { db: p.db_file(), fps: f.clone(), reuse: !req.full }),
        _ => None,
    };
    let opts = ScanOptions {
        walk: WalkOptions { cross_mounts: cfg.scan.cross_mounts },
        cache: cache_ctx,
        duplicates: req.duplicates,
        ..ScanOptions::governed(&budget)
    };
    let t1 = Instant::now();
    let (files, duplicates) = scan_all(&roots, &rs, &opts);
    let scan_ms = t1.elapsed().as_millis() as u64;
    // Decided once, here: a request that arrives later does not stop a finishing job.
    let interrupted = req.cancel.requested();
    failure::fault_point("after_scan");
    let previous_detections = match (&db, p) {
        (Some(d), Some(p)) if interrupted.is_none() => {
            previous_detections(p, d, &policy_key(&cfg.scan), &root_strs, started_unix.as_secs() as i64, &scan_id, &files)
        }
        _ => None,
    };

    let c = counts(&files);
    let (code, result) = exit_code(&c, interrupted.is_some(), duplicates.as_ref().is_some_and(|d| !d.complete));
    let m = metrics(&files, c.files_scanned, Timing { load_ms, scan_ms, wall_ms: t0.elapsed().as_millis() as u64 });
    let (sc, dc, rc) = (scope_coverage(&files, interrupted.is_some()), detection_coverage(&files), rule_coverage(&rs));
    let detected = files.iter().filter(|f| !f.findings.is_empty());
    let mut facts = Facts::of(&c, result, &sc, &dc, &rc, state_unavailable.is_some(), duplicates.as_ref());
    facts.findings_in_views = files.iter().flat_map(|f| &f.findings).filter(|x| x.content_view.is_some()).count() as u64;
    let report = ScanReport {
        schema_version: REPORT_SCHEMA_VERSION,
        scan_id: scan_id.clone(),
        summary: summary(&c, result, interrupted.is_some(), &dc, &rc),
        overview: overview(&facts),
        build: build_info(),
        started_at: rfc3339_utc(started),
        completed_at: rfc3339_utc(SystemTime::now()),
        roots: root_strs.clone(),
        roots_given,
        options: serde_json::json!({
            "workers": budget.grants().workers, "max_body_size": policy.coverage.max_body_size, "yara_timeout_s": policy.object.yara_timeout_s,
            "cross_mounts": cfg.scan.cross_mounts, "profile": "default", "mode": mode,
            "sparse_hole_base": cfg.scan.sparse_hole_base, "sparse_hole_factor": cfg.scan.sparse_hole_factor,
            "generation": manifest.as_ref().map(|m| m.id.clone()),
            "incremental": opts.cache.is_some(), "full": req.full,
        }),
        rules: rule_summary(&rs),
        signatures: signatures(&rs, manifest.as_ref()),
        metrics: m,
        counts: c,
        complete: interrupted.is_none(),
        result,
        exit_code: code,
        detection_groups: groups(detected.map(|f| (f.path.as_str(), f.findings.len() as u64))),
        files: Vec::new(),
        state_unavailable: state_unavailable.map(|reason| StateUnavailable { reason }),
        interrupted: interrupted.map(|code| Interrupted { code }),
        duplicates,
        previous_detections,
        scope_coverage: sc,
        detection_coverage: dc,
        rule_coverage: rc,
    };
    // Cache records are taken from all results before file selection drops NO_MATCH entries.
    let Some(mut db) = db else {
        let mut report = report;
        report.files = select_files(files, req.all_files);
        resolve_owners(&mut report.files);
        // A damaged state database: the result stays, but nothing was recorded, so the exit code
        // is that of an operational failure unless something was detected.
        if report.state_unavailable.is_some() {
            report.exit_code = exit_code_unrecorded(code);
        }
        let exit_code = report.exit_code;
        return Ok(Outcome { report, exit_code, report_path: None, cache: None, notices, operational_failures: Vec::new() });
    };
    let p = p.expect("stateful implies paths");
    let mut report = report;
    let (cache_info, files) = split_cache(files);
    report.files = select_files(files, req.all_files);
    resolve_owners(&mut report.files);
    if let Some(cancel_code) = interrupted {
        drop(cache_info); // partial results are never cached
        guard.disarm();
        return Ok(record_interruption(p, &cfg.metrics, &mut db, report, cancel_code, notices));
    }

    // (4) persisted canonical report, staged under a hidden name until the record is committed.
    let rp = p.reports.join(format!("{scan_id}.json"));
    let staged = staged_report(&p.reports, &scan_id);
    let text = serde_json::to_string_pretty(&report).expect("serialize report") + "\n";
    failure::fault_point("before_report");
    if let Err(e) = ensure_reports_dir(p).and_then(|_| crate::platform::write_atomic(&staged, text.as_bytes())) {
        let msg = format!("cannot persist report {}: {e}", rp.display());
        guard.disarm();
        let recorded = record_failure(p, &cfg.metrics, &mut db, &scan_id, &format!("internal: {msg}"), EXIT_INTERNAL, &mut notices);
        // D2: detection precedence. The security result is still delivered (stdout / --output)
        // with exit 1; the persistence failure is reported separately as an operational failure.
        if code == EXIT_DETECTED {
            return Ok(Outcome {
                report,
                exit_code: code,
                report_path: None,
                cache: None,
                notices,
                operational_failures: vec![if recorded {
                    format!("{msg}; the scan job is recorded as failed and its result was not persisted")
                } else {
                    format!("{msg}; the result was not persisted and the failure could not be recorded in the state database")
                }],
            });
        }
        return Err(JobError::operational(if notices.is_empty() { msg } else { format!("{msg} ({})", notices.join("; ")) }));
    }
    failure::fault_point("before_commit");

    // (5) completion transaction.
    let completion = Completion {
        id: &scan_id,
        result,
        exit_code: code,
        counts: &report.counts,
        metrics: &report.metrics,
        report_path: Some(&rp.to_string_lossy()),
        roots: &root_strs,
        fps: if opts.cache.is_some() { fps.as_ref() } else { None },
        policy: &policy_key(&cfg.scan),
        not_unpacked_by_format: &report.detection_coverage.containers_by_format,
    };
    let mut exit = code;
    let mut operational = Vec::new();
    let committed = db.complete_scan(&completion, &cache_info);
    guard.disarm();
    let cache_stats = match committed {
        Ok(s) => {
            failure::fault_point("after_commit");
            if let Err(e) = publish_staged(&staged, &rp) {
                // The record is committed; the next stateful run publishes the staged report.
                notices.push(format!("report {} not yet published (staged): {e}", rp.display()));
            }
            Some(s)
        }
        Err(e) => {
            // G-02: no completion record → the persisted report must not survive as if complete.
            let _ = std::fs::remove_file(&staged);
            operational.push(format!("scan record not committed (persisted report withdrawn): {e}"));
            exit = exit_code_unrecorded(exit);
            report.exit_code = exit;
            // Operational failure of the job (the record could not be committed). A detection
            // in this run keeps exit 1 so it is not hidden, but the job itself failed.
            if let Err(f) = db.fail_scan(&scan_id, &format!("internal: completion not committed: {e}"), EXIT_INTERNAL) {
                operational.push(format!("failure not recorded: {f}"));
            }
            None
        }
    };
    // (6) retention + metrics (failures are notices: the scan itself is recorded).
    let now_unix = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    match db.apply_retention(now_unix, cfg.state.retention_days, cfg.state.max_reports) {
        Ok(removed) => {
            for r in removed {
                // Only files inside the reports directory are ever removed.
                let rp = PathBuf::from(&r);
                if rp.parent() == Some(p.reports.as_path()) {
                    let _ = std::fs::remove_file(rp);
                }
            }
        }
        Err(e) => notices.push(format!("retention not applied: {e}")),
    }
    publish_metrics(p, &cfg.metrics, &db, &mut notices);
    let report_path = if cache_stats.is_some() { Some(rp) } else { None };
    Ok(Outcome { report, exit_code: exit, report_path, cache: cache_stats, notices, operational_failures: operational })
}

/// What became of the files the previous comparable scan detected (`None` when there was no such
/// scan, it detected nothing, or its report cannot be read: `report compare` then says so).
fn previous_detections(
    p: &Paths,
    db: &Db,
    policy: &str,
    roots: &[String],
    started: i64,
    id: &str,
    files: &[crate::model::FileResult],
) -> Option<crate::reporting::compare::PreviousDetections> {
    use crate::reporting::compare::{previous_detections, read_detections};
    let row = db.comparable_scan_before(policy, roots, started, id).ok()??;
    let path = PathBuf::from(row.report_path.filter(|_| row.files_detected != Some(0))?);
    // Persisted reports are only ever read from this mode's reports directory.
    if path.parent() != Some(p.reports.as_path()) {
        return None;
    }
    let file = crate::platform::open_regular(&path, true).ok()?;
    let (scan_id, before) = read_detections(std::io::BufReader::new(file)).ok()?;
    (scan_id == row.id).then(|| previous_detections(scan_id, &before, files))
}

/// The coverage-relevant scan policy, recorded with each completed scan. Two completed scans
/// are comparable (the health comparison of incomplete reasons) when their roots and this key
/// are equal. It holds every option that can change which files are left incomplete or not
/// examined: body-size limit, YARA timeout, mount crossing, sparse-hole budget and the
/// analysis profile. Worker count, cache use and the signature generation are not part of it:
/// they do not decide what is incomplete, and a daily signature update must not reset the
/// comparison baseline.
pub fn policy_key(scan: &crate::config::ScanCfg) -> String {
    let hole_base = scan.sparse_hole_base.bytes().map(|b| b.to_string()).unwrap_or_else(|| "unlimited".into());
    format!(
        "v1;profile=default;max_body_size={};yara_timeout_s={};cross_mounts={};sparse_hole_base={hole_base};sparse_hole_factor={}",
        scan.max_body_size, scan.yara_timeout_s, scan.cross_mounts, scan.sparse_hole_factor
    )
}

/// Explicit roots are resolved once, the same way in every mode and with or without a
/// trailing slash (like `find -H`): symlinks in the given path, including its final
/// component, are followed to an absolute, symlink-free path. Nothing below a root is ever
/// followed (the walker opens everything `O_NOFOLLOW`). Cache keys and retirement also
/// need these resolved roots. A root that cannot be resolved (missing, dangling, a symlink
/// loop) is kept as given, and the walker reports it as an error for that root.
///
/// Returns the roots to walk and, when any of them differs from what was given, the
/// given paths in the same order (for the report).
pub fn resolve_roots(given: &[PathBuf]) -> (Vec<PathBuf>, Option<Vec<String>>) {
    let roots: Vec<PathBuf> = given.iter().map(|r| std::fs::canonicalize(r).unwrap_or_else(|_| r.clone())).collect();
    let given_strs = if roots.iter().zip(given).any(|(r, g)| r.as_os_str() != g.as_os_str()) {
        Some(given.iter().map(|g| g.to_string_lossy().into_owned()).collect())
    } else {
        None
    };
    (roots, given_strs)
}

/// Build (outside the lock) and publish the metrics snapshot; problems become notices.
fn publish_metrics(p: &Paths, mcfg: &crate::config::MetricsCfg, db: &Db, notices: &mut Vec<String>) {
    let snap = crate::metrics::build(p, Some(db), &crate::state::now());
    match crate::metrics::publish(p, mcfg, &snap) {
        Ok(crate::metrics::Published::SkippedStale { state_sequence, published_sequence, .. }) => notices.push(format!(
            "metrics snapshot (state {state_sequence}) not published: a newer snapshot (state {published_sequence}) is already published"
        )),
        Ok(_) => {}
        Err(e) => notices.push(format!("metrics snapshot not published: {e}")),
    }
}

/// Name of the persisted partial report of an interrupted scan (never `<scan_id>.json`,
/// which only a completed scan has).
fn partial_report(reports: &Path, scan_id: &str) -> PathBuf {
    reports.join(format!("{scan_id}.partial.json"))
}

/// An interrupted job: persist the partial report, then record the job `interrupted` with
/// its partial counts and a link to that report. If the record cannot be written, the
/// partial report is withdrawn (nothing unlinked survives) and the failure is operational:
/// exit 4, unless a detection keeps exit 1 (D2).
/// The reports directory, created without following symlinks and checked against the trust rules.
fn ensure_reports_dir(p: &Paths) -> std::io::Result<()> {
    let policy = crate::platform::paths::TrustPolicy::for_process();
    crate::platform::ensure_dir(&p.reports, crate::platform::DIR_MODE, &policy).map(drop).map_err(Into::into)
}

fn record_interruption(
    p: &Paths,
    mcfg: &crate::config::MetricsCfg,
    db: &mut Db,
    mut report: ScanReport,
    cancel_code: usize,
    mut notices: Vec<String>,
) -> Outcome {
    let pp = partial_report(&p.reports, &report.scan_id);
    let mut operational = Vec::new();
    let persisted = serde_json::to_string_pretty(&report).map_err(|e| e.to_string()).and_then(|t| {
        ensure_reports_dir(p).and_then(|_| crate::platform::write_atomic(&pp, (t + "\n").as_bytes())).map_err(|e| e.to_string())
    });
    if let Err(e) = &persisted {
        operational.push(format!("cannot persist partial report {}: {e}", pp.display()));
    }
    let linked = persisted.is_ok().then(|| pp.to_string_lossy().into_owned());
    let recorded = db.interrupt_scan(&Interruption {
        id: &report.scan_id,
        result: report.result,
        exit_code: report.exit_code,
        counts: &report.counts,
        metrics: &report.metrics,
        report_path: linked.as_deref(),
        code: cancel_code,
    });
    let recorded = match recorded {
        Ok(true) => true,
        Ok(false) => {
            operational.push(format!("scan {} is no longer running; interruption not recorded", report.scan_id));
            false
        }
        Err(e) => {
            operational.push(format!("interruption not recorded: {e}"));
            false
        }
    };
    if !recorded && linked.is_some() {
        let _ = std::fs::remove_file(&pp);
    }
    publish_metrics(p, mcfg, db, &mut notices);
    if !operational.is_empty() {
        report.exit_code = exit_code_unrecorded(report.exit_code);
    }
    let exit_code = report.exit_code;
    let report_path = if recorded { linked.map(PathBuf::from) } else { None };
    Outcome { report, exit_code, report_path, cache: None, notices, operational_failures: operational }
}

/// Records the job as `failed`; returns whether the record could be written (a failing
/// database cannot be relied on to record its own failure, D2).
fn record_failure(
    p: &Paths,
    mcfg: &crate::config::MetricsCfg,
    db: &mut Db,
    id: &str,
    reason: &str,
    code: i32,
    notices: &mut Vec<String>,
) -> bool {
    // G-02: a failed job has no completion record, so a report it may already have
    // published must not survive as if complete (only ever inside this mode's reports dir).
    let _ = std::fs::remove_file(p.reports.join(format!("{id}.json")));
    let _ = std::fs::remove_file(staged_report(&p.reports, id));
    match db.fail_scan(id, reason, code) {
        Ok(_) => {
            publish_metrics(p, mcfg, db, notices);
            true
        }
        Err(e) => {
            notices.push(format!("scan {id}: failure not recorded: {e}"));
            false
        }
    }
}

/// Records the job as `failed` if it is left any other way than through the completion
/// transaction or an explicit failure record — in practice a panic unwinding to the
/// process-level boundary in main() (exit 4). Uses its own connection: the job's
/// connection may be mid-statement when the panic started.
struct FailGuard<'a> {
    paths: Option<&'a Paths>,
    metrics: &'a crate::config::MetricsCfg,
    id: String,
}

impl FailGuard<'_> {
    fn disarm(&mut self) {
        self.paths = None;
    }
}

impl Drop for FailGuard<'_> {
    fn drop(&mut self) {
        let Some(p) = self.paths else { return };
        let reason = if std::thread::panicking() {
            format!("internal: {}", failure::last_panic())
        } else {
            "internal: scan job ended without a completion record".to_string()
        };
        if let Ok(mut db) = Db::open(&p.db_file()) {
            let mut notices = Vec::new();
            record_failure(p, self.metrics, &mut db, &self.id, &reason, EXIT_INTERNAL, &mut notices);
        }
    }
}

const STAGED_SUFFIX: &str = ".json.pending";

/// Hidden staging name of a persisted report (never referenced by a record).
fn staged_report(reports: &Path, scan_id: &str) -> PathBuf {
    reports.join(format!(".{scan_id}{STAGED_SUFFIX}"))
}

fn publish_staged(staged: &Path, rp: &Path) -> std::io::Result<()> {
    std::fs::rename(staged, rp)?;
    crate::platform::sync_dir(rp.parent().unwrap_or(Path::new(".")))
}

/// Settle staged reports left by a crash (P3-SC-01): publish the report of a committed
/// (`complete`) scan, remove the staged report of a scan that will never complete
/// (`interrupted`, or no record at all); leave those of `running` scans (a concurrent job).
/// Only files inside this mode's reports directory are touched.
fn settle_staged_reports(reports: &Path, db: &Db, notices: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(reports) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(id) = name.strip_prefix('.').and_then(|n| n.strip_suffix(STAGED_SUFFIX)) else { continue };
        let staged = e.path();
        match db.scan(id) {
            Ok(Some(row)) if row.status == "running" => {}
            Ok(Some(row)) if row.status == "complete" => {
                let rp = reports.join(format!("{id}.json"));
                if let Err(err) = publish_staged(&staged, &rp) {
                    notices.push(format!("staged report of completed scan {id} not published: {err}"));
                } else {
                    notices.push(format!("published the staged report of completed scan {id}"));
                }
            }
            Ok(_) => {
                let _ = std::fs::remove_file(&staged);
            }
            Err(_) => {}
        }
    }
}

/// Move the cache payloads (record, path key) out of the results (no copies); the
/// report keeps everything it serializes.
fn split_cache(mut files: Vec<crate::model::FileResult>) -> (Vec<crate::model::FileResult>, Vec<crate::model::FileResult>) {
    let mut cache = Vec::new();
    for f in files.iter_mut().filter(|f| f.cache_put.is_some() || f.cache == crate::model::CacheUse::Hit) {
        let mut x = crate::model::FileResult::new(String::new(), false, 0, f.disposition, vec![], vec![], false, 0);
        x.cache = f.cache;
        x.cache_put = f.cache_put.take();
        x.path_bytes = std::mem::take(&mut f.path_bytes);
        cache.push(x);
    }
    (cache, files)
}
