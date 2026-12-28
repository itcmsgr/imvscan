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
//! 2. scan (incremental cache if enabled); its new rows are written in batches meanwhile;
//! 3. build the canonical report once; every output (stdout JSON/human, the
//!    persisted report, the database record, metrics) derives from it;
//! 4. stage the persisted report atomically under a hidden name (`reports/.<scan_id>.json.pending`);
//! 5. one transaction: old cache rows retired, completion record, counters; then publish the staged report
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
//! Providers whose rules may not be used now are decided when the rules are loaded
//! (`generation::eligibility`): the scan runs with all other rules, names what is missing and is
//! INCOMPLETE unless something was detected or is suspicious. It is refused only if no rule remains.
//! Development mode (`--rules DIR`) is stateless: no record, no cache, no persisted report.
//!
//! Admission comes before all of this: with exclusive coordination (the default), a scan that may not start
//! now ends as DEFERRED, before rules are loaded and before any record exists.
//!
//! Cooperative cancellation (`Request::cancel`, set by the CLI on SIGINT/SIGTERM): no new
//! file is discovered or started, files in progress stop at the next block and are
//! PARTIAL (a YARA scan that has started may run up to its own time limit), and the job ends with
//! the files scanned so far: result DETECTED or INCOMPLETE (never COMPLETE_NO_MATCH), `complete:
//! false`, a persisted partial report `reports/<scan_id>.partial.json` and an `interrupted`
//! record with the partial counts (one transaction, `scans_interrupted_total`). The partial
//! result is never published as `<scan_id>.json` and never counted as a
//! completed scan. A cancellation requested after the scan phase does not change a job
//! that is already finishing. The time limit of a scan (`scan.max_duration_s`) stops it in
//! the same way and through the same token; it counts from the start of the job, so loading
//! the rules is included, waiting for admission is not.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::config::Config;
use crate::engine::{Event, ScanOptions, cache, in_path_order, scan_with};
use crate::filesystem::walker::{WalkOptions, pseudo_root};
use crate::generation::eligibility::Eligibility;
use crate::governor::admission::admit_and_say;
use crate::governor::{
    AdmissionRequest, CONSERVATIVE_FALLBACK, Ceilings, Clock, Counter, DeferReason, GovernorHandle, Growth, JobClass, KernelTelemetry,
    LimitPolicy, NoTelemetry, NotAdmitted, Preset, ResourceReport, StopReason, TelemetrySource, run_controlled, wait_for_calm,
};
use crate::intel::{baseline, context, php};
use crate::maintenance::alert;
use crate::platform::disk;
use crate::platform::paths::{Mode, Paths};
use crate::platform::reading::Reading;
use crate::platform::{CancelToken, failure, rfc3339_utc};
use crate::reporting::compare;
use crate::reporting::details::resolve_owners;
use crate::reporting::operator::{BaselineFacts, CmsFacts, Facts, NotUsedFacts, groups, idle_providers, overview};
use crate::reporting::{
    EXIT_CHANGED, EXIT_COMPLETE_NO_MATCH, EXIT_INTERNAL, EXIT_REVIEW, Interrupted, REPORT_SCHEMA_VERSION, ScanReport, StateUnavailable,
    Timing, active_rules, build_info, exit_code, exit_code_unrecorded, rule_coverage, rule_summary, select_files, signatures, summary,
    totals::Totals, write_json,
};
use crate::signatures::{RuleSet, load_dir};
use crate::state::jobs::{CacheStats, Completion, Interruption};
use crate::state::stream::{Stream, Written};
use crate::state::{Db, JobLiveness, Recovered, job_liveness, postponed};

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
    /// Comparison of WordPress, Joomla, Drupal and PrestaShop with their releases (`--cms-integrity`, `--cms-reference`, `--cms-store`).
    pub cms: crate::intel::cms::Options,
    /// Also report exact duplicate files (`--duplicates`).
    pub duplicates: Option<crate::intel::duplicates::Options>,
    /// Also report what is unusual about the place and the name of files (`--observations`).
    pub observations: bool,
    /// Analyse PHP code (off with `--no-php-analysis`).
    pub php_analysis: bool,
    /// Make a local integrity baseline, or compare with one (`baseline create`, `--baseline`). Needs resolved paths and one root.
    pub baseline: Option<baseline::Wanted>,
    /// Cooperative cancellation (see the module documentation).
    pub cancel: CancelToken,
    /// How long to wait for another scan to end when only one may run (`--wait-admission`).
    pub wait_admission: Duration,
    /// Told at once for which job it waits.
    pub say: fn(&str),
    /// Told now and then how many files are checked, how many of them have findings, and why the scan is paused, if it is.
    pub progress: Option<&'a mut dyn FnMut(u64, u64, Option<&'static str>)>,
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
/// `deferred`: neither; the job may start later (exit 2).
#[derive(Debug)]
pub struct JobError {
    pub message: String,
    pub operational: bool,
    pub deferred: Option<DeferReason>,
}
impl std::fmt::Display for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl JobError {
    fn config(message: impl Into<String>) -> Self {
        JobError { message: message.into(), operational: false, deferred: None }
    }
    fn operational(message: impl Into<String>) -> Self {
        JobError { message: message.into(), operational: true, deferred: None }
    }
}

/// Rule loading: a missing, invalid or ineligible rule source is a prerequisite error.
fn err(e: impl std::fmt::Display) -> JobError {
    JobError::config(e.to_string())
}

/// State database: prerequisite (newer schema, migration refused) → 3; anything else (including
/// a failed, rolled-back migration) → 4.
fn state_err(e: crate::state::StateError) -> JobError {
    JobError { operational: !e.prerequisite, message: e.message, deferred: None }
}

/// Settings with which every scan is refused (also asked by `doctor`).
pub fn check_settings(cfg: &crate::config::Config) -> Result<(), JobError> {
    if cfg.scan.workers == 0 || cfg.scan.max_body_size == 0 {
        return Err(JobError::config("scan.workers and scan.max_body_size must be > 0"));
    }
    Ok(())
}

/// Results on their way to the state database: findings and cache rows that wait for a busy database (4 MiB each),
/// the page cache of SQLite and the walk.
const COLLECTOR_MEMORY: u64 = 12 << 20;
/// For each worker: 64 files that wait to be read and 64 results, each with a long path.
const QUEUE_MEMORY: u64 = 1 << 20;

/// Most workers under `auto` if the administrator set none. No limit of the product.
pub const AUTO_MOST_WORKERS: usize = 8;

/// The design target of a scan with the default settings and the bundled rules, in MiB. Not a limit: `doctor` warns when the
/// settings can need more and the administrator has set no budget.
pub const MEMORY_TARGET_MIB: u64 = 256;

/// Memory that a scan can need, in bytes (also asked by `doctor`): the loaded rules, the results on their way to the
/// database and, for each worker, its queue, one whole file, its normalised view (never longer than the file) and the
/// PHP analysis. Not in it, because the number of files is not known before: the files that the report names, and
/// the short record of every file that a comparison of duplicates or with a CMS keeps.
pub fn memory_need(rules: u64, workers: usize, max_body_size: usize, php_analysis: bool) -> u64 {
    let analysis = if php_analysis { crate::intel::php::MEMORY_PER_WORKER } else { 0 };
    let worker = (max_body_size as u64).saturating_mul(2).saturating_add(analysis + QUEUE_MEMORY);
    rules.saturating_add(COLLECTOR_MEMORY).saturating_add((workers as u64).saturating_mul(worker))
}

/// What this server lets one process use, read before the rules are loaded (also asked by `doctor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRoom {
    /// The hard limit of the cgroup of this process and of those above it. What others in the same cgroup use is not taken off,
    /// because that can change at any time.
    pub limit: Reading<u64>,
    /// `MemAvailable`.
    pub free: Reading<u64>,
}

/// How the memory that a scan can need fits into a [`MemoryRoom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryFit {
    Fits,
    /// The kernel would end the scan at this limit.
    AboveLimit(u64),
    /// More than is free now. Not refused: the need is estimated high, and other programs can give memory back.
    AboveFree(u64),
    /// There can be a limit, but it cannot be read. Never taken for "no limit".
    LimitNotKnown,
}

impl MemoryRoom {
    pub fn read() -> Self {
        let (limit, free) = crate::platform::cgroup::own_memory();
        MemoryRoom { limit, free }
    }

    pub fn fit(&self, need: u64) -> MemoryFit {
        match (self.limit, self.free) {
            (Reading::Known(limit), _) if need > limit => MemoryFit::AboveLimit(limit),
            (Reading::Unknown | Reading::Error, _) => MemoryFit::LimitNotKnown,
            (_, Reading::Known(free)) if need > free => MemoryFit::AboveFree(free),
            // A kernel without cgroups has no such limit.
            (Reading::Known(_) | Reading::Unlimited | Reading::Unsupported, _) => MemoryFit::Fits,
        }
    }
}

impl MemoryFit {
    /// What to say about a scan that can need `need` bytes; none: it fits.
    pub fn text(&self, need: u64) -> Option<String> {
        let need = need.div_ceil(1 << 20);
        match self {
            MemoryFit::Fits => None,
            MemoryFit::AboveLimit(n) => Some(format!(
                "the scan can need {need} MiB, but this process may use at most {} MiB (memory limit of its cgroup, for example MemoryMax= \
                 of a systemd unit, or of a container)",
                n >> 20
            )),
            MemoryFit::AboveFree(n) => {
                Some(format!("the scan can need {need} MiB, but only {} MiB of memory are free on this server now", n >> 20))
            }
            MemoryFit::LimitNotKnown => Some(format!(
                "the memory limit of this process (its cgroup) cannot be read; the scan can need {need} MiB, and it is not known whether it may \
                 use that"
            )),
        }
    }
}

/// Refuses a scan that can need more than the kernel lets this process use. Otherwise what to say, if anything.
fn fits_in_memory(room: &MemoryRoom, need: u64) -> Result<Option<String>, JobError> {
    let fit = room.fit(need);
    let Some(text) = fit.text(need) else { return Ok(None) };
    if let MemoryFit::AboveLimit(_) = fit {
        return Err(JobError::config(format!(
            "refusing to scan: {text}. Raise that limit, use fewer workers (--workers) or a smaller file limit (--max-body-size)"
        )));
    }
    Ok(Some(format!("WARNING: {text}")))
}

/// Workers at the start of a scan. Under auto the setting is the most, and the scan gets there step by step.
pub fn start_workers(cfg: &Config, cpus: usize) -> usize {
    match cfg.governor.preset {
        Preset::Manual => cfg.scan.workers,
        _ => cfg.scan.workers.min(CONSERVATIVE_FALLBACK.workers).min(cpus),
    }
}

/// How far a scan under `auto` may grow from `workers` on. `rules`: memory of the loaded rules, 0 if it is not known.
pub fn growth(cfg: &Config, ceilings: &Ceilings, workers: usize, cpus: usize, rules: u64, php_analysis: bool) -> Growth {
    let need = |rules, n| memory_need(rules, n, cfg.scan.max_body_size, php_analysis);
    // The memory of a scanner grows with its rules, and was measured for the bundled ones only. As much as the rules themselves is
    // more than that. A size that is not known gives no room.
    let worker_bytes = if rules == 0 { u64::MAX } else { (need(0, 1) - need(0, 0)).saturating_add(rules) };
    let all = |n: usize| need(rules, workers).saturating_add(worker_bytes.saturating_mul((n - workers) as u64));
    let wanted = if cfg.scan.workers_chosen { cfg.scan.workers } else { AUTO_MOST_WORKERS };
    let most = (workers..=wanted.min(cpus)).rev().find(|n| ceilings.admits_memory(all(*n))).unwrap_or(workers);
    Growth { set: cfg.scan.workers, most, cpus, worker_bytes }
}

/// The given paths where nothing is, also a symbolic link to nothing. A path that cannot be looked at
/// (no permission, a link loop) is not among them: the walker reports it with its reason.
pub fn missing_roots(given: &[PathBuf]) -> Vec<&Path> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let gone = |r: &&PathBuf| matches!(std::fs::canonicalize(r), Err(e) if matches!(e.kind(), NotFound | NotADirectory));
    given.iter().filter(gone).map(PathBuf::as_path).collect()
}

/// Refuses a scan of which every path is missing: an argument error, there is nothing to scan (also
/// asked by `doctor`, and by the command before it prepares any rules).
pub fn refuse_missing_roots(given: &[PathBuf]) -> Result<(), JobError> {
    let missing = missing_roots(given);
    if given.is_empty() || missing.len() < given.len() {
        return Ok(());
    }
    let names: Vec<String> = missing.iter().map(|p| p.display().to_string()).collect();
    Err(JobError::config(crate::reporting::operator::missing_paths_text(&names)))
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

/// What a scan writes below the state directory, estimated high: the last report twice (a new one is written beside
/// the published ones), the journal of the database, which grows with the database up to 8 MiB, and 1 MiB for the rest.
fn state_need(p: &Paths) -> u64 {
    let size = |f: &Path| std::fs::metadata(f).map_or(0, |m| m.len());
    let reports = std::fs::read_dir(&p.reports).into_iter().flatten().flatten().filter_map(|e| e.metadata().ok());
    let last = reports.filter(|m| m.is_file()).max_by_key(|m| m.modified().ok()).map_or(0, |m| m.len());
    2 * last + size(&p.db_file()).min(8 << 20) + (1 << 20)
}

/// Said when neither the command line nor the configuration names a directory.
pub const NO_ROOTS: &str = "Name the directory to scan, for example: imvscan scan /var/www";

pub fn run(req: Request<'_>) -> Result<Outcome, JobError> {
    let cfg = req.config;
    check_settings(cfg)?;
    if req.roots.is_empty() {
        return Err(JobError::config(NO_ROOTS));
    }
    refuse_missing_roots(&req.roots)?;
    let missing_paths: Vec<String> = missing_roots(&req.roots).iter().map(|p| p.to_string_lossy().into_owned()).collect();
    let asked = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let scan_id = format!("SCAN-{}-{}", asked.as_millis(), std::process::id());
    let (roots, roots_given) = resolve_roots(&req.roots);
    // Resources come from the governor (manual mode: the configured worker count, no
    // adaptation) and the job's fixed limit policy; the job's token is its one stop path.
    let preset = cfg.governor.preset;
    let ceilings = Ceilings::from_config(cfg);
    let telemetry: Box<dyn TelemetrySource> = match preset {
        Preset::Manual => Box::new(NoTelemetry),
        _ => Box::new(roots.iter().fold(KernelTelemetry::default(), |k, r| k.watch(&crate::governor::kernel::storage_domain(r, None)))),
    };
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let start = start_workers(cfg, cpus);
    // Before the rules are loaded, because loading alone can reach the limit. Their need was measured when they were compiled; for a
    // rules directory it is not known yet, so the sum is checked again below.
    let room = MemoryRoom::read();
    let measured = match (&req.rules, req.paths) {
        (Rules::Generation(id), Some(p)) => {
            let id = id.map(str::to_string).or_else(|| crate::generation::current(p).ok().flatten());
            id.and_then(|id| crate::generation::read_manifest(p, &id).ok()).map_or(0, |m| m.load_peak_rss_bytes)
        }
        _ => 0,
    };
    fits_in_memory(&room, memory_need(measured, start, cfg.scan.max_body_size, req.php_analysis))?;
    let governor = GovernorHandle::new(preset, start, ceilings.clone(), telemetry).map_err(|e| JobError::config(e.to_string()))?;
    // Held until this function returns, after the record and the report are final.
    let admitted = admitted_when_calm(&req, &governor, &scan_id, &roots)?;
    let started = SystemTime::now();
    let started_unix = started.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let t0 = Instant::now();
    let mut notices: Vec<String> = admitted.notice.iter().cloned().collect();
    // Before any thread of the job starts, because each thread inherits the priority.
    if let Some(s) = preset.scheduling() {
        crate::platform::yield_to_others(s.nice.into());
    }
    // The time limit counts from here.
    let budget = governor.job_budget(JobClass::Reader, LimitPolicy::from_config(cfg), req.cancel.clone());
    let cpu_at_start = crate::platform::cpu_time_ms();

    let mut eligibility = Eligibility::default();
    let (rs, manifest, mode): (RuleSet, Option<crate::generation::GenManifest>, String) = match req.rules {
        Rules::Dir(d) => (load_dir(d).map_err(err)?, None, "rules-dir".into()),
        Rules::Generation(id) => {
            let p = req.paths.ok_or_else(|| JobError::config("generation mode needs resolved paths"))?;
            let l = crate::generation::load(p, id).map_err(err)?;
            if !l.eligibility.not_used.is_empty() {
                notices.push(format!(
                    "WARNING: rules that may not be used were left out, the result is incomplete: {}. Next: {}",
                    l.eligibility.reasons(),
                    l.eligibility.next_step(p)
                ));
            }
            notices.extend(l.eligibility.warnings.iter().map(|w| format!("WARNING: provider {}: {}", w.provider, w.text)));
            eligibility = l.eligibility;
            (l.rules, Some(l.manifest), serde_json::to_value(p.mode).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default())
        }
    };
    let load_ms = t0.elapsed().as_millis() as u64;
    // A rule set with no executable rule can only ever produce a clean result without having
    // run any detection logic: refuse it before any scan record exists (a prerequisite error).
    if active_rules(&rs) == 0 {
        let rc = rule_coverage(&rs);
        if let Some(p) = req.paths.filter(|_| !eligibility.not_used.is_empty()) {
            return Err(JobError::config(format!(
                "refusing to scan: the scanner is not ready, no rule of the active generation may be used and executed ({}). Next: {}",
                eligibility.reasons(),
                eligibility.next_step(p)
            )));
        }
        return Err(JobError::config(format!(
            "refusing to scan: the rule set has no executable rule ({} received: {} unsupported, {} invalid, {} suppressed); \
             a scan without detection logic cannot produce a result",
            rc.rules_received, rc.rules_unsupported, rc.rules_invalid, rc.rules_suppressed
        )));
    }
    // Every worker holds a file and works on it, on top of the loaded rules and the results on their way. Activation checked only
    // the rules, so the sum is checked here, before any scan record exists.
    let rules = manifest.as_ref().map(|m| m.load_peak_rss_bytes).filter(|n| *n > 0).or_else(crate::platform::peak_rss_bytes).unwrap_or(0);
    let (workers, body) = (governor.worker_permits(), cfg.scan.max_body_size);
    let need = memory_need(rules, workers, body, req.php_analysis);
    if !ceilings.admits_memory(need) {
        return Err(JobError::config(format!(
            "refusing to scan: {workers} worker(s) and files of up to {body} bytes (scan.max_body_size) can need {} MiB, \
             above limits.memory_budget_mib = {}; raise the budget, use fewer workers (--workers) or a smaller file limit (--max-body-size){}",
            need.div_ceil(1 << 20),
            cfg.limits.memory_budget_mib,
            if req.php_analysis { ", or switch the PHP analysis off (--no-php-analysis)" } else { "" }
        )));
    }
    notices.extend(fits_in_memory(&room, need)?);
    if preset != Preset::Manual {
        budget.allow_growth(growth(cfg, &ceilings, workers, cpus, rules, req.php_analysis));
    }
    failure::fault_point("after_load");

    // State only in generation mode with state enabled.
    let stateful = manifest.is_some() && cfg.state.enabled;
    let p = req.paths;
    let root_strs: Vec<String> = roots.iter().map(|r| r.to_string_lossy().into_owned()).collect();
    // A root on a pseudo filesystem holds no stored files to scan: refused before any scan
    // record exists (an argument error), so it can never look like a scanned scope.
    refuse_pseudo_roots(&roots)?;
    // The same for a reference that cannot be used. What this reads has a budget of its own, so that the
    // resources in the report are those of the scan; the time limit of the job includes it.
    if req.cms.wanted() {
        let own = governor.job_budget(JobClass::Reader, budget.policy().clone(), req.cancel.clone());
        crate::intel::cms::verify(&req.cms, &roots, started, &own).map_err(JobError::config)?;
    }

    if let Some(p) = p.filter(|_| stateful)
        && let Some(why) = disk::too_small(&p.reports, state_need(p))
    {
        note_postponed(&req, &roots, DeferReason::Disk, None);
        return Err(JobError {
            message: format!(
                "scan DEFERRED ({}): {why} for the report and the record of the scan. Nothing was scanned and no scan was recorded. \
                 Free some space and scan again, or set state.enabled = false to scan without a record",
                DeferReason::Disk.as_str()
            ),
            operational: false,
            deferred: Some(DeferReason::Disk),
        });
    }

    if matches!(req.baseline, Some(baseline::Wanted::Create { .. }))
        && let Some(why) = p.and_then(|p| disk::low(&p.baselines, disk::Level::defer(&cfg.limits)))
    {
        return Err(JobError {
            message: format!(
                "baseline DEFERRED ({}): {why}; see limits.disk_defer_percent and limits.disk_defer_mib. No baseline was made and nothing was scanned; \
                 a normal scan does not wait for this level",
                DeferReason::Disk.as_str()
            ),
            operational: false,
            deferred: Some(DeferReason::Disk),
        });
    }
    // Before any scan record too: a name that is in use, a directory that is another one now.
    let fail_on_change = req.baseline.as_ref().is_some_and(baseline::Wanted::fail_on_change);
    let mut watch = match (req.baseline, p, roots.as_slice()) {
        (None, ..) => None,
        (Some(w), Some(p), [root]) => Some(baseline::Watch::new(w, &p.baselines, root).map_err(state_err)?),
        (Some(_), ..) => return Err(JobError::config("a baseline needs one directory and an installation or --root")),
    };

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
            let rec = settle_dead(p, &mut d, notices)?;
            notices.extend(rec.iter().filter_map(|r| alert(&r.id, r.saved)));
            if !rec.is_empty() {
                let ids: Vec<&str> = rec.iter().map(|r| r.id.as_str()).collect();
                notices.push(format!("recovered {} interrupted scan record(s): {}", rec.len(), ids.join(", ")));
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
    // Before this scan completes and makes some of them good.
    let postponed_scans = db.as_ref().map(postponed::open).transpose().unwrap_or_else(|e| {
        notices.push(format!("it is not known whether earlier scans were postponed: {e}. See: imvscan doctor"));
        None
    });
    let postponed_scans = postponed_scans.flatten();
    let beside: Vec<String> =
        db.as_ref().and_then(|d| d.running_scans().ok()).unwrap_or_default().into_iter().map(|r| r.id).filter(|i| *i != scan_id).collect();
    // From here on the job has a `running` record: any way out other than the completion
    // transaction must record it as `failed`.
    let mut guard = FailGuard { paths: p.filter(|_| db.is_some()), metrics: &cfg.metrics, id: scan_id.clone(), say: req.say };
    let policy = budget.policy();
    let fps = manifest.as_ref().map(|m| crate::generation::fingerprints(m, policy.coverage.max_body_size));
    let cache_ctx = match (&db, p, &fps) {
        (Some(_), Some(p), Some(f)) if cfg.scan.incremental => {
            Some(cache::CacheCtx { db: p.db_file(), fps: f.clone(), reuse: !req.full, began: (crate::platform::wall_ns(), budget.now()) })
        }
        _ => None,
    };
    let opts = ScanOptions {
        walk: WalkOptions { cross_mounts: cfg.scan.cross_mounts, describe: watch.is_some() },
        cache: cache_ctx,
        duplicates: req.duplicates,
        observations: req.observations,
        php_analysis: req.php_analysis,
        ..ScanOptions::governed(&budget)
    };
    let comparable = policy_key(&cfg.scan, req.php_analysis);
    let baseline = Baseline { policy: &comparable, roots: &root_strs, started: started_unix.as_secs() as i64, id: &scan_id };
    let previous = db.as_ref().zip(p).and_then(|(d, p)| Previous::load(p, d, &baseline));
    // Only what the report can name stays in memory.
    let mut files = Vec::new();
    let mut totals = Totals::default();
    let (mut not_observed, mut nothing_found) = (context::Numbers::default(), php::Numbers::default());
    let stopped = || req.cancel.requested().is_some();
    let mut stream = db.as_mut().map(|d| Stream::new(d, &scan_id, fps.as_ref().filter(|_| opts.cache.is_some()), &stopped));
    let (mut progress, mut done, mut found) = (req.progress, 0u64, 0u64);
    let t1 = Instant::now();
    // The record and the report have to fit at the end. A disk that was that full before is no reason to stop: it can be part
    // of an attack.
    let space = p.filter(|_| stateful).map(|p| (p, state_need(p), disk::low(&p.reports, disk::Level::FLOOR).is_some()));
    let disk_full = || {
        space.is_some_and(|(p, need, was_low)| {
            disk::too_small(&p.reports, need).is_some() || !was_low && disk::low(&p.reports, disk::Level::FLOOR).is_some()
        })
    };
    let mut fuse = crate::reporting::FuseEntered::default();
    let mut each = |e: Event| {
        if let Some(w) = &mut watch {
            w.add(&e);
        }
        let mut r = match e {
            Event::File(r, _) => r,
            Event::FuseEntered(path) => return fuse.add(&path),
            Event::Object(_) | Event::NotListed(..) => return,
            Event::Idle => {
                if let Some(s) = &mut stream {
                    s.tick();
                }
                if let Some(tell) = &mut progress {
                    tell(done, found, budget.pause_reason());
                }
                return;
            }
        };
        totals.add(&r);
        if let Some(tell) = &mut progress {
            done += 1;
            found += u64::from(r.needs_review());
            // Rarely enough that it costs nothing.
            if done.is_multiple_of(64) {
                tell(done, found, budget.pause_reason());
            }
        }
        if let Some(s) = &mut stream {
            s.add(&mut r);
        }
        if req.all_files || r.is_named() || previous.as_ref().is_some_and(|b| b.wanted.contains(&r.path_bytes)) {
            files.push(r);
            return;
        }
        not_observed.count(&r);
        nothing_found.count(&r);
    };
    let ((entries, duplicates), server) =
        run_controlled(&governor, &budget, disk_full, || scan_with(&roots, &rs, &opts, req.cms.wanted(), &mut each));
    let written = stream.map(Stream::finish);
    in_path_order(&mut files);
    let scan_ms = t1.elapsed().as_millis() as u64;
    // Decided once, here: a request that arrives later does not stop a finishing job.
    let interrupted = req.cancel.requested();
    let cpu_ms = crate::platform::cpu_time_ms().zip(cpu_at_start).map(|(now, then)| now.saturating_sub(then));
    budget.record(Counter::CpuMs, cpu_ms.unwrap_or(0));
    let resources = ResourceReport { preset, server, ..budget.report(&admitted, cpu_ms) };
    failure::fault_point("after_scan");
    let previous_detections = match (&db, previous) {
        (Some(d), Some(b)) if interrupted.is_none() => b.became(d, &baseline, &eligibility, &files),
        _ => None,
    };

    let m = totals.metrics(Timing { load_ms, scan_ms, wall_ms: t0.elapsed().as_millis() as u64 });
    let (c, sc, dc) = totals.finish(req.php_analysis, interrupted.is_some());
    // Before the exit code: a comparison that is not complete is a missing part of the analysis.
    let (mut baseline_integrity, mut new_baseline) = (None, None);
    match watch.map(|w| w.finish(interrupted.is_some())) {
        Some(baseline::Finished::Compared(r)) => baseline_integrity = Some(*r),
        Some(baseline::Finished::New(n)) => new_baseline = Some(n),
        None => {}
    }
    // A part of the analysis is missing although every file was read.
    let missing = duplicates.as_ref().is_some_and(|d| !d.complete)
        || !eligibility.not_used.is_empty()
        || baseline_integrity.as_ref().is_some_and(|b| !b.complete);
    let (mut code, result) = exit_code(&c, interrupted.is_some(), missing);
    if fail_on_change && code == EXIT_COMPLETE_NO_MATCH && baseline_integrity.as_ref().is_some_and(|b| b.differences() > 0) {
        code = EXIT_CHANGED;
    }
    let mut operational = Vec::new();
    if let Some(n) = new_baseline {
        let generation = manifest.as_ref().map(|m| m.id.as_str());
        let about = baseline::About { scan_id: &scan_id, generation, result, created_at: rfc3339_utc(started) };
        let (report, failure) = n.publish(&about);
        if let Some(f) = failure {
            operational.push(f);
            code = exit_code_unrecorded(code);
        }
        if let (Some(d), Some(seal)) = (&db, &report.seal) {
            let detail = serde_json::json!({ "action": "create", "name": report.name, "seal": seal, "directory": report.directory, "entries": report.entries });
            if let Err(e) = d.audit("baseline", &detail) {
                notices.push(format!("the new baseline is not in the audit records: {e}"));
            }
        }
        baseline_integrity = Some(report);
    }
    let (dc, rc) = (dc.without_providers(&eligibility.not_used), rule_coverage(&rs));
    // The result, the coverage and the resources of the scan are decided: this cannot change them.
    // It reads files too, so it is governed like the scan.
    let cms_integrity = req.cms.wanted().then(|| {
        let check = || crate::intel::cms::check(&entries, &roots, &req.cms, started, &budget, interrupted.is_some());
        run_controlled(&governor, &budget, disk_full, check).0
    });
    let detected = files.iter().filter(|f| !f.findings.is_empty());
    let mut facts = Facts::of(&c, result, &sc, &dc, &rc, state_unavailable.is_some(), duplicates.as_ref());
    let stopped_by = interrupted.map(StopReason::from_code);
    facts.time_limit = stopped_by == Some(StopReason::Deadline);
    facts.ended = stopped_by.and_then(|r| crate::reporting::operator::ended_by(r.as_str()));
    facts.findings_in_views = files.iter().flat_map(|f| &f.findings).filter(|x| x.content_view.is_some()).count() as u64;
    let observations = req.observations.then(|| context::report(&files, not_observed, interrupted.is_some()));
    let php_analysis = req.php_analysis.then(|| php::report(&files, nothing_found, interrupted.is_some()));
    facts.missing_paths = missing_paths.clone();
    facts.postponed_scans = postponed_scans.as_ref().map(postponed::Open::text);
    let fuse_entered = (fuse.file_systems > 0).then_some(fuse);
    facts.fuse_entered = fuse_entered.clone();
    let too_large = files.iter().filter(|f| f.reasons.contains(&crate::model::Reason::SizeLimit));
    facts.too_large = too_large.take(crate::reporting::operator::SHOWN).map(|f| f.path.clone()).collect();
    let unreadable = files.iter().filter(|f| f.reasons.contains(&crate::model::Reason::PermissionDenied));
    facts.unreadable = unreadable.take(crate::reporting::operator::SHOWN).map(|f| f.path.clone()).collect();
    facts.not_used = eligibility.not_used.iter().map(NotUsedFacts::of).collect();
    facts.provider_warnings = eligibility.warnings.iter().map(|w| (w.provider.clone(), w.text.clone())).collect();
    facts.idle = Some(idle_providers(&eligibility.states));
    facts.cms = cms_integrity.as_ref().map(CmsFacts::of);
    facts.baseline = baseline_integrity.as_ref().map(BaselineFacts::of);
    facts.files_observed = observations.as_ref().map_or(0, |o| o.files_observed);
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
        missing_paths,
        postponed_scans,
        fuse_entered,
        options: serde_json::json!({
            "workers": budget.grants().workers, "max_body_size": policy.coverage.max_body_size, "yara_timeout_s": policy.object.yara_timeout_s,
            "cross_mounts": cfg.scan.cross_mounts, "profile": "default", "mode": mode,
            "sparse_hole_base": cfg.scan.sparse_hole_base, "sparse_hole_factor": cfg.scan.sparse_hole_factor,
            "generation": manifest.as_ref().map(|m| m.id.clone()),
            "incremental": opts.cache.is_some(), "full": req.full, "php_analysis": req.php_analysis,
        }),
        rules: rule_summary(&rs),
        signatures: signatures(&rs, manifest.as_ref(), eligibility),
        metrics: m,
        counts: c,
        complete: interrupted.is_none(),
        result,
        exit_code: code,
        detection_groups: groups(detected.map(|f| (f.path.as_str(), f.findings.len() as u64))),
        files: Vec::new(),
        state_unavailable: state_unavailable.map(|reason| StateUnavailable { reason }),
        interrupted: interrupted.map(|code| Interrupted { code, reason: StopReason::from_code(code).as_str() }),
        resources,
        baseline_integrity,
        cms_integrity,
        duplicates,
        previous_detections,
        observations,
        php_analysis,
        scope_coverage: sc,
        detection_coverage: dc,
        rule_coverage: rc,
    };
    let Some(mut db) = db else {
        let mut report = report;
        report.files = select_files(files, req.all_files);
        resolve_owners(&mut report.files);
        // A damaged state database: the result stays, but nothing was recorded, so the exit code
        // is that of an operational failure unless there are files to review.
        if report.state_unavailable.is_some() {
            report.exit_code = exit_code_unrecorded(code);
        }
        let exit_code = report.exit_code;
        return Ok(Outcome { report, exit_code, report_path: None, cache: None, notices, operational_failures: operational });
    };
    let p = p.expect("stateful implies paths");
    let Written { stored, cache_error, finding_error } = written.unwrap_or_default();
    if let Some(e) = finding_error {
        notices.push(format!("WARNING: findings could not be saved while the scan ran, they are only in its report: {e}"));
    }
    if let Some(e) = &cache_error {
        notices.push(format!("the cache was not written completely, the next scan reads these files again: {e}"));
    }
    let mut report = report;
    report.files = select_files(files, req.all_files);
    resolve_owners(&mut report.files);
    if let Some(cancel_code) = interrupted {
        guard.disarm();
        let mut out = record_interruption(p, &cfg.metrics, &mut db, report, cancel_code, notices);
        out.operational_failures.extend(operational);
        return Ok(out);
    }

    // (4) persisted canonical report, staged under a hidden name until the record is committed.
    let rp = p.reports.join(format!("{scan_id}.json"));
    let staged = staged_report(&p.reports, &scan_id);
    failure::fault_point("before_report");
    if let Err(e) = ensure_reports_dir(p).and_then(|_| crate::platform::write_atomic_with(&staged, |w| write_json(&report, w))) {
        let msg = format!("cannot persist report {}: {e}", rp.display());
        guard.disarm();
        let recorded = record_failure(p, &cfg.metrics, &mut db, &scan_id, &format!("internal: {msg}"), EXIT_INTERNAL, &mut notices);
        // D2: precedence of files to review. The security result is still delivered (stdout / --output)
        // with exit 1; the persistence failure is reported separately as an operational failure.
        if code == EXIT_REVIEW {
            operational.push(if recorded {
                format!("{msg}; the scan job is recorded as failed and its result was not persisted")
            } else {
                format!("{msg}; the result was not persisted and the failure could not be recorded in the state database")
            });
            return Ok(Outcome { report, exit_code: code, report_path: None, cache: None, notices, operational_failures: operational });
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
        retire: opts.cache.is_some() && cache_error.is_none(),
        beside: &beside,
        policy: &comparable,
        not_unpacked_by_format: &report.detection_coverage.containers_by_format,
    };
    let mut exit = code;
    let committed = db.complete_scan(&completion);
    guard.disarm();
    let cache_stats = match committed {
        Ok(retired) => {
            failure::fault_point("after_commit");
            if let Err(e) = publish_staged(&staged, &rp) {
                // The record is committed; the next stateful run publishes the staged report.
                notices.push(format!("report {} not yet published (staged): {e}", rp.display()));
            }
            Some(CacheStats { stored, retired })
        }
        Err(e) => {
            // G-02: no completion record → the persisted report must not survive as if complete.
            let _ = std::fs::remove_file(&staged);
            operational.push(format!("scan record not committed (persisted report withdrawn): {e}"));
            exit = exit_code_unrecorded(exit);
            report.exit_code = exit;
            // Operational failure of the job (the record could not be committed). Files
            // to review in this run keep exit 1 so it is not hidden, but the job itself failed.
            if let Err(f) = db.fail_scan(&scan_id, &format!("internal: completion not committed: {e}"), EXIT_INTERNAL) {
                operational.push(format!("failure not recorded: {f}"));
            }
            None
        }
    };
    // (6) retention + metrics (failures are notices: the scan itself is recorded).
    let now_unix = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    if let Err(e) = retention(p, cfg, &mut db, now_unix) {
        notices.push(format!("retention not applied: {e}"));
    }
    publish_metrics(p, &cfg.metrics, &db, &mut notices);
    let report_path = if cache_stats.is_some() { Some(rp) } else { None };
    Ok(Outcome { report, exit_code: exit, report_path, cache: cache_stats, notices, operational_failures: operational })
}

/// The detected and suspicious files of the previous comparable scan, read before this one starts: their
/// results stay in memory. There is none when there was no such scan, it had no such file, or its report
/// cannot be read: `report compare` then says so.
struct Previous {
    row: String,
    scan_id: String,
    before: Vec<compare::Before>,
    wanted: HashSet<Vec<u8>>,
}

impl Previous {
    fn load(p: &Paths, db: &Db, now: &Baseline<'_>) -> Option<Self> {
        let row = db.comparable_scan_before(now.policy, now.roots, now.started, now.id).ok()??;
        let path = PathBuf::from(row.report_path.filter(|_| row.files_detected != Some(0) || row.files_suspicious.is_some_and(|n| n > 0))?);
        // Persisted reports are only ever read from this mode's reports directory.
        if path.parent() != Some(p.reports.as_path()) {
            return None;
        }
        let file = crate::platform::open_regular(&path, true).ok()?;
        let (scan_id, before) = compare::read_detections(std::io::BufReader::new(file)).ok()?;
        (scan_id == row.id).then(|| Previous { row: row.id, scan_id, wanted: compare::wanted(&before), before })
    }

    /// What became of them. Nothing is said if another scan has become the previous one meanwhile: the
    /// results that it would need were not kept.
    fn became(
        self,
        db: &Db,
        now: &Baseline<'_>,
        eligibility: &Eligibility,
        files: &[crate::model::FileResult],
    ) -> Option<compare::PreviousDetections> {
        let row = db.comparable_scan_before(now.policy, now.roots, now.started, now.id).ok()??;
        let not_used: Vec<&str> = eligibility.not_used.iter().map(|n| n.provider.as_str()).collect();
        (row.id == self.row).then(|| compare::previous_detections(self.scan_id, &self.before, files, &not_used))
    }
}

/// This scan, to find the one that it can be compared with.
struct Baseline<'a> {
    policy: &'a str,
    roots: &'a [String],
    started: i64,
    id: &'a str,
}

/// The coverage-relevant scan policy, recorded with each completed scan. Two completed scans
/// are comparable (the health comparison of incomplete reasons) when their roots and this key
/// are equal. It holds every option that can change which files are left incomplete or not
/// examined: body-size limit, YARA timeout, mount crossing, sparse-hole budget and the
/// analysis profile. Worker count, cache use and the signature generation are not part of it:
/// they do not decide what is incomplete, and a daily signature update must not reset the
/// comparison baseline. The PHP analysis is on in a normal scan and named only when it was off:
/// the keys of earlier versions, which had none, stay comparable.
pub fn policy_key(scan: &crate::config::ScanCfg, php_analysis: bool) -> String {
    let hole_base = scan.sparse_hole_base.bytes().map(|b| b.to_string()).unwrap_or_else(|| "unlimited".into());
    format!(
        "v1;profile=default;max_body_size={};yara_timeout_s={};cross_mounts={};sparse_hole_base={hole_base};sparse_hole_factor={}{}",
        scan.max_body_size,
        scan.yara_timeout_s,
        scan.cross_mounts,
        scan.sparse_hole_factor,
        if php_analysis { "" } else { ";php_analysis=off" }
    )
}

/// Explicit roots are resolved once, the same way in every mode and with or without a
/// trailing slash (like `find -H`): symlinks in the given path, including its final
/// component, are followed to an absolute, symlink-free path. Nothing below a root is ever
/// followed (the walker opens everything `O_NOFOLLOW`). Cache keys and retirement also
/// need these resolved roots. A root that cannot be resolved (missing, dangling, a symlink
/// loop) is kept as given, and the walker reports it as an error for that root; a scan of which every
/// path is missing does not start ([`refuse_missing_roots`]).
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

/// A scan that did not start leaves a line in the history. The exit code is the same without it: a database that cannot be written
/// now is no reason for another result. But then nothing else names this scan later, and that is said.
fn note_postponed(req: &Request<'_>, roots: &[PathBuf], reason: DeferReason, running: Option<&str>) {
    if let Some(p) = req.paths.filter(|_| req.config.state.enabled) {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
        let why = match postponed::record(&p.db_file(), reason.as_str(), running, roots, now) {
            Ok(true) => return,
            Ok(false) => "there is no scan history yet".into(),
            Err(e) => e.to_string(),
        };
        (req.say)(&format!("WARNING: this postponed scan was not recorded, so imvscan status will not name it: {why}"));
    }
}

/// Start only when no other job runs and the server is not too loaded. While it waits for the server it does not hold the lease, so
/// that others can work.
fn admitted_when_calm(
    req: &Request<'_>,
    governor: &GovernorHandle,
    scan_id: &str,
    roots: &[PathBuf],
) -> Result<crate::governor::Admitted, JobError> {
    let cfg = req.config;
    let wait = req.wait_admission.min(crate::governor::admission::MAX_WAIT);
    let (mut waited, mut said) = (Duration::ZERO, false);
    loop {
        let request = AdmissionRequest {
            kind: crate::governor::JobKind::MalwareScan,
            mode: cfg.limits.coordination,
            chosen: cfg.limits.coordination_chosen,
            locks: req.paths.map(|p| p.locks.as_path()),
            required: req.paths.is_some_and(|p| p.mode == Mode::System),
            scan_id,
            roots,
            wait: wait.saturating_sub(waited),
        };
        let mut admitted = admit_and_say(&request, &Clock::default(), &req.cancel, &mut |t| (req.say)(t)).map_err(|e| match e {
            NotAdmitted::Deferred(d) => {
                // A person who stopped the wait knows it.
                if d.stopped.is_none() {
                    note_postponed(req, roots, d.reason, d.holder.as_ref().map(|h| h.scan_id.as_str()));
                }
                JobError { message: d.to_string(), operational: false, deferred: Some(d.reason) }
            }
            NotAdmitted::Unusable(why) => JobError::config(why),
        })?;
        waited += admitted.waited;
        if wait_for_calm(governor, Duration::ZERO, &req.cancel).is_ok() {
            admitted.waited = waited;
            return Ok(admitted);
        }
        drop(admitted);
        let left = wait.saturating_sub(waited);
        if !said && !left.is_zero() {
            said = true;
            (req.say)(&format!("waiting until the server has less to do, at most {} s", left.as_secs()));
        }
        match wait_for_calm(governor, left, &req.cancel) {
            Ok(w) => waited += w,
            Err(why) => {
                if req.cancel.requested().is_none() {
                    note_postponed(req, roots, DeferReason::Pressure, None);
                }
                return Err(JobError {
                    message: format!(
                        "scan DEFERRED ({}): the server is too busy, {why}; nothing was scanned and no scan was recorded. Next: start it \
                         again when the server has less to do, or let it wait with --wait-admission SECONDS",
                        DeferReason::Pressure.as_str()
                    ),
                    operational: false,
                    deferred: Some(DeferReason::Pressure),
                });
            }
        }
    }
}

/// Settle what dead scans left: their records, their reports without a record, and staged reports. A scan that lives, or that cannot
/// be proven dead, is not touched. Called at the start of a scan and by the maintenance.
pub(crate) fn settle_dead(p: &Paths, db: &mut Db, notices: &mut Vec<String>) -> Result<Vec<Recovered>, crate::state::StateError> {
    let rec = db.recover_interrupted()?;
    // G-02: a recovered scan never completed, so any report file it published is not backed
    // by a completion record; remove it (only ever inside this mode's reports directory).
    for Recovered { id, .. } in &rec {
        let _ = std::fs::remove_file(p.reports.join(format!("{id}.json")));
        // A partial report written just before the process died, never linked to a record.
        let _ = std::fs::remove_file(partial_report(&p.reports, id));
    }
    settle_staged_reports(&p.reports, db, notices);
    Ok(rec)
}

/// Remove old scan records and their report files; the number of reports.
pub(crate) fn retention(p: &Paths, cfg: &Config, db: &mut Db, now: i64) -> Result<usize, crate::state::StateError> {
    let removed = db.apply_retention(now, cfg.state.retention_days, cfg.state.max_reports)?;
    for r in &removed {
        // Only files inside the reports directory are ever removed.
        let rp = Path::new(r);
        if rp.parent() == Some(p.reports.as_path()) {
            let _ = std::fs::remove_file(rp);
        }
    }
    Ok(removed.len())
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
    let persisted =
        ensure_reports_dir(p).and_then(|_| crate::platform::write_atomic_with(&pp, |w| write_json(&report, w))).map_err(|e| e.to_string());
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
    /// Told at once what the scan had found.
    say: fn(&str),
}

/// The line about the saved findings of a scan that ends without a report. None: there are none.
fn saved_line(id: &str, saved: Result<u64, crate::state::StateError>) -> Option<String> {
    match saved {
        Ok(n) => alert(id, n),
        Err(e) => Some(format!(
            "ALERT: scan {id} ended without a report, and not every file was checked. Its saved findings could not be counted, so there \
             can be some: {e}. Next: `{}`",
            crate::reporting::command("imvscan report detections", id, "SCAN")
        )),
    }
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
        let saved = Db::open(&p.db_file()).and_then(|mut db| {
            record_failure(p, self.metrics, &mut db, &self.id, &reason, EXIT_INTERNAL, &mut Vec::new());
            db.files_with_saved_findings(&self.id)
        });
        if let Some(line) = saved_line(&self.id, saved) {
            (self.say)(&line);
        }
    }
}

#[cfg(test)]
#[test]
fn findings_that_cannot_be_counted_are_never_none() {
    assert_eq!(saved_line("S-1", Ok(0)), None);
    let some = saved_line("S-1", Ok(3)).unwrap_or_default();
    assert!(some.contains("saved findings in 3 file(s)") && some.contains("S-1"), "{some}");
    let e = Db::open_read(Path::new("/nonexistent/state.sqlite")).map(drop).err();
    let unknown = e.and_then(|e| saved_line("S-1", Err(e))).unwrap_or_default();
    assert!(unknown.contains("could not be counted") && unknown.contains("report detections"), "{unknown}");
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
            // It lives and publishes its report itself, in a moment.
            Ok(Some(row)) if row.status == "complete" && matches!(job_liveness(&row), JobLiveness::Running) => {}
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
