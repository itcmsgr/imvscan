// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Canonical scan report: counts, result and exit code derived only from per-file results
// Implements: ADR-021, ADR-044, ADR-011, ADR-039
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — report implementation and accounting-reconciliation tests
// Assisted-by: Claude Code (Anthropic) — interrupted-scan result mapping
// Assisted-by: ChatGPT (OpenAI) — canonical-result and reporting design
// Assisted-by: Claude Code (Anthropic) — per-reason incomplete counts and increase comparison
// Assisted-by: Claude Code (Anthropic) — file coverage dimension, report summary and signature providers
// Assisted-by: Claude Code (Anthropic) — duplicate-analysis completeness in the exit code
// Assisted-by: Claude Code (Anthropic) — provider version and exit code of an unrecorded result
// =============================================================================
//! The canonical scan report. Every count, the result and the exit code are
//! derived from the per-file results — no independent counters (ADR-021).

pub mod compare;
pub mod details;
pub mod escape;
pub mod html;
pub mod operator;

use std::collections::BTreeMap;

use serde::Serialize;

use crate::model::{Coverage, Disposition, FileResult, INCOMPLETE_REASONS, Verdict};
use crate::signatures::{CoverageTotals, LoadTimings, RuleSet};

/// Canonical report schema version. 0.2-p2 adds the P2 incremental-cache fields to 0.1-p0
/// (`counts.files_cache_hit`, `counts.files_hash_reevaluated`, `options.incremental`,
/// `options.full`, per-file `cache`). 0.3 adds the coverage dimensions (`scope_coverage`,
/// `detection_coverage`, `rule_coverage`), the `container_not_unpacked` reason and the
/// NOT_UNPACKED coverage; every
/// 0.2-p2 field is unchanged. 0.4 adds `counts.incomplete_by_reason` (every 0.3 field is
/// unchanged). 0.5 adds `summary` and `signatures` (every 0.4 field is unchanged). 0.6 adds the blocks
/// `overview`, `detection_groups` and, only with `scan --duplicates`, `duplicates`; for detected files only,
/// `owner`, `modified_at` and `sha256`; `rule_metadata` and `content_view` of a finding; `version` and `version_date` of a
/// provider; `path_hex` of a path that is not UTF-8; `previous_detections`; the `pseudo_filesystem` and
/// `content_incomplete` reasons; and `exit_code` can be 4 (every other 0.5 field is unchanged).
/// Shape: docs/schemas/scan-report.schema.json.
pub const REPORT_SCHEMA_VERSION: &str = "0.6";

/// Exit codes (D-01 / ADR-011): detection takes precedence over incompleteness.
pub const EXIT_COMPLETE_NO_MATCH: i32 = 0;
pub const EXIT_DETECTED: i32 = 1;
pub const EXIT_INCOMPLETE: i32 = 2;
pub const EXIT_CONFIG: i32 = 3;
/// Unexpected internal failure (defect). Never a configuration error, never a result (ADR-036).
pub const EXIT_INTERNAL: i32 = 4;

/// Exit-code table `(code, name, meaning)`: the single source of the exit-code documentation
/// (docs/reference/exit-codes.md and the man page EXIT STATUS section are generated from it).
pub const EXIT_CODES: &[(i32, &str, &str)] = &[
    (
        EXIT_COMPLETE_NO_MATCH,
        "COMPLETE_NO_MATCH",
        "Scan: no rule matched and no file of the scanned scope was left incomplete. Policy exclusions (other mounts, pseudo \
         filesystems, symlinks below a root, non-regular files), containers whose members were not unpacked and received rules that were not \
         executed (unsupported or invalid) do not change this code; they are counted in the report (`scope_coverage`, \
         `detection_coverage`, `rule_coverage`) and named on its result line. Any other command: success.",
    ),
    (
        EXIT_DETECTED,
        "DETECTED",
        "Scan: at least one rule matched. Takes precedence over 2 and 4: detections are reported even when coverage is incomplete \
         or when the result could not be persisted (the persistence failure is then reported separately on stderr as \
         `OPERATIONAL FAILURE`).",
    ),
    (
        EXIT_INCOMPLETE,
        "INCOMPLETE",
        "Scan: no rule matched but at least one file was not fully scanned (unreadable, vanished or changed, size limit, \
         work budget; a container that was not unpacked does not count), or the scan was interrupted (SIGINT/SIGTERM) \
         before it reached every file; this is NOT a clean result. The reasons are counted per reason in \
         `counts.incomplete_by_reason`; for routine, stable reasons monitor the per-reason change (`report health`, \
         `imvscan_last_scan_incomplete_increase`) rather than this code alone. \
         With `--duplicates` also when the duplicate analysis is incomplete (`duplicates.complete` is false). Duplicates \
         themselves never change the exit code. \
         Also `rules coverage` when the rule accounting does not reconcile.",
    ),
    (
        EXIT_CONFIG,
        "CONFIG",
        "Configuration, argument or prerequisite error (e.g. the state database has a newer schema than this build, a schema \
         migration was refused because a scan job is still running, there is no active signature generation, the rule set \
         has no executable rule, or a scan root is on a pseudo filesystem such as proc or sysfs); no scan result \
         was produced and nothing was changed. \
         Also `config validate` (invalid), `db check` (problems), `doctor` and `report health` (a check failed), `metrics validate` (errors).",
    ),
    (
        EXIT_INTERNAL,
        "INTERNAL",
        "Internal or operational I/O failure (a defect, or e.g. the state database or report could not be written, or a schema \
         migration failed and was rolled back: not enough free space, backup or validation failure; the message names the kept \
         backup). \
         Nothing is recorded as complete; the failure is reported on stderr as `OPERATIONAL FAILURE` or `INTERNAL FAILURE`. \
         Also `help --json` when a command has no status declaration.",
    ),
];

#[derive(Debug, Serialize)]
pub struct BuildInfo {
    pub engine_version: &'static str,
    pub arch: &'static str,
    pub libc: &'static str,
    pub yara_mode: &'static str,
}

pub fn build_info() -> BuildInfo {
    BuildInfo {
        engine_version: env!("CARGO_PKG_VERSION"),
        arch: std::env::consts::ARCH,
        libc: if cfg!(target_env = "musl") { "musl" } else { "gnu" },
        yara_mode: if cfg!(feature = "yara") {
            "pulley"
        } else if cfg!(feature = "yara-engine") {
            "jit"
        } else {
            "disabled"
        },
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Counts {
    pub files_discovered: u64,
    pub files_scanned: u64,
    pub files_skipped: u64,
    pub files_incomplete: u64,
    pub files_error: u64,
    pub files_detected: u64,
    /// Results reused from the incremental cache (file not read).
    pub files_cache_hit: u64,
    /// Cached results with hash rules re-evaluated from stored digests (file not read).
    pub files_hash_reevaluated: u64,
    pub findings: u64,
    /// Detection attribution: findings per provider (not detection effectiveness).
    pub detections_by_provider: BTreeMap<String, u64>,
    pub by_verdict: BTreeMap<String, u64>,
    pub by_coverage: BTreeMap<String, u64>,
    pub by_reason: BTreeMap<String, u64>,
    /// Incomplete files per reason: every key of [`INCOMPLETE_REASONS`], zeros included. A file
    /// with several reasons counts once under each. Not-unpacked containers are not incomplete
    /// (`detection_coverage.containers_not_unpacked`); policy exclusions neither
    /// (`scope_coverage`).
    pub incomplete_by_reason: BTreeMap<String, u64>,
}

/// Every key of [`INCOMPLETE_REASONS`] with count 0.
pub fn zero_incomplete_by_reason() -> BTreeMap<String, u64> {
    INCOMPLETE_REASONS.iter().map(|r| (r.to_string(), 0)).collect()
}

/// A reason whose count of incomplete files grew from one scan to the next comparable one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IncompleteIncrease {
    pub reason: String,
    /// Files with this reason in the previous comparable scan (0 when the reason is new).
    pub previous: u64,
    pub current: u64,
}

/// The reasons whose incomplete-file count increased from `previous` (the previous comparable
/// scan) to `current`; a reason absent from `previous` counts as 0 there, so a new reason is
/// an increase. Stable and decreasing counts are not listed. Without a previous comparable
/// scan there is nothing to compare (NO_BASELINE): callers do not call this.
pub fn incomplete_increases(current: &BTreeMap<String, u64>, previous: &BTreeMap<String, u64>) -> Vec<IncompleteIncrease> {
    current
        .iter()
        .filter_map(|(reason, &cur)| {
            let prev = previous.get(reason).copied().unwrap_or(0);
            (cur > prev).then(|| IncompleteIncrease { reason: reason.clone(), previous: prev, current: cur })
        })
        .collect()
}

/// File coverage of a whole scan: a dimension of its own, never derived from the verdict. A
/// scan with detections is COMPLETE only when no file was left incomplete, like any other scan.
/// Metrics, health, status, statistics and the reports all use these values.
pub const FILE_COVERAGE_COMPLETE: &str = "COMPLETE";
pub const FILE_COVERAGE_PARTIAL: &str = "PARTIAL";
/// The record does not say (never shown as complete).
pub const FILE_COVERAGE_UNKNOWN: &str = "UNKNOWN";

/// File coverage from the number of incomplete files and whether the scan was interrupted
/// before it reached every file.
pub fn file_coverage(files_incomplete: u64, interrupted: bool) -> &'static str {
    if files_incomplete > 0 || interrupted { FILE_COVERAGE_PARTIAL } else { FILE_COVERAGE_COMPLETE }
}

/// The plain summary at the top of the report: a projection of `counts`, `detection_coverage`
/// and `rule_coverage` (no counters of its own).
#[derive(Debug, Serialize)]
pub struct Summary {
    pub result: &'static str,
    /// COMPLETE or PARTIAL (see [`file_coverage`]), whatever the result is.
    pub file_coverage: &'static str,
    pub files_detected: u64,
    pub findings: u64,
    pub files_scanned: u64,
    pub files_incomplete: u64,
    /// Policy exclusions (not incomplete).
    pub files_skipped: u64,
    pub containers_not_unpacked: u64,
    pub rules_received: u64,
    pub rules_active: u64,
    /// Received rules that are neither active nor suppressed on purpose.
    pub rules_not_executed: u64,
}

pub fn summary(c: &Counts, result: &'static str, interrupted: bool, dc: &DetectionCoverage, rc: &RuleCoverage) -> Summary {
    Summary {
        result,
        file_coverage: file_coverage(c.files_incomplete, interrupted),
        files_detected: c.files_detected,
        findings: c.findings,
        files_scanned: c.files_scanned,
        files_incomplete: c.files_incomplete,
        files_skipped: c.files_skipped,
        containers_not_unpacked: dc.containers_not_unpacked,
        rules_received: rc.rules_received,
        rules_active: rc.rules_active,
        rules_not_executed: rc.not_executed(),
    }
}

/// The signatures the scan used, from the manifest of its generation and the accounting of
/// the loaded rules. A value that is not recorded is null, never guessed.
#[derive(Debug, Serialize)]
pub struct Signatures {
    /// Null for a development scan of a rules directory.
    pub generation: Option<String>,
    pub created_at: Option<String>,
    pub providers: Vec<ProviderRules>,
}

#[derive(Debug, Serialize)]
pub struct ProviderRules {
    pub provider: String,
    /// The provider's own version of the rules: for rules that are part of the package, the
    /// upstream revision they were taken from. Null for imported rules (the import does not
    /// record one) and administrator rules.
    pub version: Option<String>,
    /// Date of that version (YYYY-MM-DD).
    pub version_date: Option<String>,
    /// Imported snapshot the rules come from (null: administrator rules, not imported).
    pub revision: Option<String>,
    /// When that snapshot was imported.
    pub imported_at: Option<String>,
    pub rules_received: u64,
    pub rules_active: u64,
    pub rules_suppressed: u64,
    pub rules_unsupported: u64,
    pub rules_invalid: u64,
}

/// Upstream revision and its date recorded in the id of a snapshot that is part of the package
/// (`bundled-YYYYMMDD-REVISION-DIGEST`), or `None` for an id of any other form: read, never guessed.
fn bundled_version(id: &str) -> Option<(String, String)> {
    let mut parts = id.strip_prefix("bundled-")?.split('-');
    let (date, revision, digest) = (parts.next()?, parts.next()?, parts.next()?);
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    if parts.next().is_some() || date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) || !hex(revision) || !hex(digest) {
        return None;
    }
    Some((revision.to_string(), format!("{}-{}-{}", &date[..4], &date[4..6], &date[6..])))
}

pub fn signatures(rules: &RuleSet, manifest: Option<&crate::generation::GenManifest>) -> Signatures {
    let snapshot_of = |provider: &str| -> Option<String> {
        let mut ids = manifest?.sources.iter().filter(|s| s.provider == provider).map(|s| s.snapshot.as_deref());
        let first = ids.next()??;
        // One provider, one snapshot; anything else is not a revision.
        ids.all(|x| x == Some(first)).then(|| first.to_string())
    };
    let provider = |(name, g): (&String, &crate::signatures::GroupTotals)| {
        let revision = snapshot_of(name);
        let (version, version_date) = revision.as_deref().and_then(bundled_version).unzip();
        ProviderRules {
            provider: name.clone(),
            version,
            version_date,
            imported_at: revision.as_deref().and_then(crate::feeds::snapshot_time),
            revision,
            rules_received: g.rules_received,
            rules_active: g.rules_active,
            rules_suppressed: g.rules_suppressed,
            rules_unsupported: g.rules_unsupported,
            rules_invalid: g.rules_invalid,
        }
    };
    Signatures {
        generation: manifest.map(|m| m.id.clone()),
        created_at: manifest.map(|m| m.created_at.clone()),
        providers: rules.coverage.by_provider.iter().map(provider).collect(),
    }
}

#[derive(Debug, Serialize)]
pub struct RuleSummary {
    #[serde(flatten)]
    pub totals: CoverageTotals,
    pub unique_body_signatures: usize,
    pub unique_anchors: usize,
    pub unique_hashes: usize,
    pub by_provider: std::collections::BTreeMap<String, crate::signatures::GroupTotals>,
    pub reconciled: bool,
    pub load: LoadTimings,
}

/// Measurement block (ADR-039). Every byte figure states what it counts;
/// every rate states its numerator and its time base.
#[derive(Debug, Serialize)]
pub struct Metrics {
    /// Sum of sizes of all regular files discovered (scanned or failed).
    pub corpus_bytes: u64,
    /// Bytes the malware scan read from disk. What a requested duplicate comparison read in
    /// addition is in `duplicates.reads`; its time is part of `scan_ms`.
    pub bytes_read: u64,
    /// corpus_bytes − bytes_read (oversized files with no same-size hash rule are not read).
    pub bytes_not_read: u64,
    /// Bytes inspected per engine (a byte read once may be inspected by several engines).
    pub bytes_inspected_hash: u64,
    pub bytes_inspected_pattern: u64,
    pub bytes_inspected_yara: u64,
    /// Zero bytes fed for holes of sparse files instead of reading them (included in
    /// `bytes_inspected_hash` when hashed). Files stopped by the hole budget are counted
    /// in `counts.by_reason.sparse_hole_budget`.
    pub bytes_hole_zeros: u64,
    /// Rule loading/compilation (before the first file is opened).
    pub load_ms: u64,
    /// Discovery + reading + matching (excludes rule loading).
    pub scan_ms: u64,
    /// load_ms + scan_ms + reporting, measured from process start of the command.
    pub wall_ms: u64,
    pub cpu_time_ms: Option<u64>,
    pub peak_rss_bytes: Option<u64>,
    pub files_scanned_per_sec: f64,
    /// corpus_bytes / scan time — "how fast a tree of this size is covered".
    pub effective_mib_per_sec: f64,
    /// bytes_read / scan time — disk read rate.
    pub read_mib_per_sec: f64,
}

pub struct Timing {
    pub load_ms: u64,
    pub scan_ms: u64,
    pub wall_ms: u64,
}

pub fn metrics(files: &[FileResult], files_scanned: u64, t: Timing) -> Metrics {
    let mut m = Metrics {
        corpus_bytes: 0,
        bytes_read: 0,
        bytes_not_read: 0,
        bytes_inspected_hash: 0,
        bytes_inspected_pattern: 0,
        bytes_inspected_yara: 0,
        bytes_hole_zeros: 0,
        load_ms: t.load_ms,
        scan_ms: t.scan_ms,
        wall_ms: t.wall_ms,
        cpu_time_ms: crate::platform::cpu_time_ms(),
        peak_rss_bytes: crate::platform::peak_rss_bytes(),
        files_scanned_per_sec: 0.0,
        effective_mib_per_sec: 0.0,
        read_mib_per_sec: 0.0,
    };
    for f in files {
        if f.disposition != Disposition::Skipped {
            m.corpus_bytes += f.size;
        }
        m.bytes_read += f.bytes_read;
        m.bytes_inspected_hash += f.inspected.hash;
        m.bytes_inspected_pattern += f.inspected.pattern;
        m.bytes_inspected_yara += f.inspected.yara;
        m.bytes_hole_zeros += f.inspected.hole_zeros;
    }
    m.bytes_not_read = m.corpus_bytes.saturating_sub(m.bytes_read);
    let secs = (t.scan_ms as f64 / 1000.0).max(1e-3);
    m.files_scanned_per_sec = files_scanned as f64 / secs;
    m.effective_mib_per_sec = m.corpus_bytes as f64 / 1_048_576.0 / secs;
    m.read_mib_per_sec = m.bytes_read as f64 / 1_048_576.0 / secs;
    m
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub schema_version: &'static str,
    pub scan_id: String,
    pub summary: Summary,
    /// The same facts in plain words: what needs attention, what was not checked, what to do next.
    pub overview: operator::Overview,
    pub build: BuildInfo,
    pub started_at: String,
    pub completed_at: String,
    /// Explicit roots as scanned: resolved once (symlinks in the given path followed).
    pub roots: Vec<String>,
    /// The roots as given, in the same order as `roots`; present only when one differs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roots_given: Option<Vec<String>>,
    pub options: serde_json::Value,
    pub rules: RuleSummary,
    pub signatures: Signatures,
    pub counts: Counts,
    pub metrics: Metrics,
    /// True when the scan ran to its end. False only for an interrupted scan (`interrupted`
    /// is then present): the report holds the files finished before the interruption.
    pub complete: bool,
    pub result: &'static str,
    /// The exit code of the process: that of `result`, or 4 when nothing was detected and the
    /// result could not be recorded (`result` still says what the scan found).
    pub exit_code: i32,
    /// Detected files per site or directory (bounded).
    pub detection_groups: operator::Groups,
    pub files: Vec<FileResult>,
    /// Present only when the state database could not be used: the scan ran without state
    /// (no incremental cache, no scan record, no persisted report).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_unavailable: Option<StateUnavailable>,
    /// Present only when the scan was cancelled before it finished (partial coverage).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interrupted: Option<Interrupted>,
    /// Exact duplicate files; present only when they were requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<crate::intel::duplicates::DuplicateReport>,
    /// Only when an earlier comparable scan detected something and its report can be read: which of
    /// those files this scan did not find, and could not check as far as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_detections: Option<compare::PreviousDetections>,
    /// Were all objects of the declared scope examined? Policy exclusions are counted here.
    pub scope_coverage: ScopeCoverage,
    /// Did every analyzer run on each scanned file?
    pub detection_coverage: DetectionCoverage,
    /// How much of the rule set received is executed by this engine.
    pub rule_coverage: RuleCoverage,
}

/// At most this many paths are listed per bounded path list of a coverage block.
pub const COVERAGE_PATHS_MAX: usize = 100;

/// Scope coverage values: every object of the declared scope examined; examined except for
/// the counted policy exclusions; or not (a failure inside the scope, or an interruption).
pub const SCOPE_COMPLETE: &str = "COMPLETE";
pub const SCOPE_COMPLETE_WITHIN_POLICY: &str = "COMPLETE_WITHIN_POLICY";
pub const SCOPE_INCOMPLETE: &str = "INCOMPLETE";

/// Scope coverage (separate from the verdict and from detection coverage). A policy
/// exclusion (another mount while `cross_mounts` is off, a pseudo filesystem, a symlink
/// below a root, a non-regular file) is not a failure and does not by itself make the result INCOMPLETE;
/// it is counted and, up to [`COVERAGE_PATHS_MAX`], listed. Failures (unreadable,
/// vanished, changed objects) and an interruption make the scope INCOMPLETE.
#[derive(Debug, Clone, Serialize)]
pub struct ScopeCoverage {
    pub coverage: &'static str,
    pub policy_excluded: u64,
    pub policy_excluded_by_reason: BTreeMap<String, u64>,
    /// The first excluded objects in path order.
    pub policy_excluded_paths: Vec<ExcludedPath>,
    pub policy_excluded_paths_truncated: bool,
    /// Objects of the scope that could not be examined (disposition ERROR).
    pub failed: u64,
    pub interrupted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExcludedPath {
    pub path: String,
    /// The exact bytes of a path that is not valid UTF-8.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
    pub reason: String,
}

/// Detection coverage values.
pub const DETECTION_COMPLETE: &str = "COMPLETE";
pub const DETECTION_NOT_UNPACKED: &str = "NOT_UNPACKED";
pub const DETECTION_PARTIAL: &str = "PARTIAL";

/// Detection coverage of the scanned files: PARTIAL when any scanned file was not fully
/// inspected (size limit, budget, timeout, ...; each of these already makes the result
/// INCOMPLETE); otherwise NOT_UNPACKED when some containers were scanned as their outer
/// bytes only; otherwise COMPLETE. Not-unpacked containers are a separate, counted category:
/// they do not change the result or the exit code.
#[derive(Debug, Clone, Serialize)]
pub struct DetectionCoverage {
    pub coverage: &'static str,
    /// Scanned files with PARTIAL coverage.
    pub files_partial: u64,
    /// Reasons of the PARTIAL files.
    pub by_reason: BTreeMap<String, u64>,
    /// Containers whose members were not unpacked (coverage NOT_UNPACKED, or PARTIAL when
    /// something else was also incomplete).
    pub containers_not_unpacked: u64,
    pub containers_by_format: BTreeMap<String, u64>,
    /// The first not-unpacked containers in path order (they are otherwise listed in `files`
    /// only with `--all`).
    pub container_paths: Vec<String>,
    pub container_paths_truncated: bool,
}

/// Rule coverage of the loaded rule set: rules received versus rules executed, and the
/// formats this engine does not (fully) execute. Informational: it never changes the
/// result or the exit code. A rule set with no active rule is refused before a scan.
#[derive(Debug, Clone, Serialize)]
pub struct RuleCoverage {
    pub rules_received: u64,
    pub rules_active: u64,
    /// Valid rules removed on purpose by an exclusion list (not a coverage gap).
    pub rules_suppressed: u64,
    /// Unsupported, including deferred formats and rules of an engine not built in.
    pub rules_unsupported: u64,
    pub rules_invalid: u64,
    /// rules_active / rules_received in percent (one decimal); 0 when nothing was received.
    pub active_pct: f64,
    /// True when every received rule is active or suppressed.
    pub complete: bool,
    /// Formats with received rules of which none is executed.
    pub formats_not_executed: Vec<String>,
    /// Formats with some, but not all, received rules executed.
    pub formats_partially_executed: Vec<String>,
}

impl RuleCoverage {
    /// Received rules that were not executed (unsupported or invalid). Rules suppressed by an
    /// exclusion list are left out on purpose and are not a gap.
    pub fn not_executed(&self) -> u64 {
        self.rules_received.saturating_sub(self.rules_active + self.rules_suppressed)
    }
}

/// A cooperative cancellation ended the scan early: files not reached were not scanned,
/// so the result is never COMPLETE_NO_MATCH.
#[derive(Debug, Clone, Serialize)]
pub struct Interrupted {
    /// The caller's cancellation code (the CLI uses the signal number: 2 SIGINT, 15 SIGTERM).
    pub code: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateUnavailable {
    pub reason: String,
}

fn label<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

fn reason_key(r: &crate::model::Reason) -> String {
    match serde_json::to_value(r) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(serde_json::Value::Object(m)) => m.keys().next().cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

pub fn counts(files: &[FileResult]) -> Counts {
    let mut c = Counts { files_discovered: files.len() as u64, incomplete_by_reason: zero_incomplete_by_reason(), ..Default::default() };
    for f in files {
        match f.disposition {
            Disposition::Scanned => c.files_scanned += 1,
            Disposition::Skipped => c.files_skipped += 1,
            Disposition::Error => c.files_error += 1,
        }
        if f.is_incomplete() {
            c.files_incomplete += 1;
            let mut keys: Vec<&'static str> = f.reasons.iter().filter_map(|r| r.incomplete_key()).collect();
            keys.sort_unstable();
            keys.dedup();
            for k in keys {
                *c.incomplete_by_reason.entry(k.to_string()).or_default() += 1;
            }
        }
        if f.verdict == Verdict::Detected {
            c.files_detected += 1;
        }
        match f.cache {
            crate::model::CacheUse::Hit => c.files_cache_hit += 1,
            crate::model::CacheUse::HashReevaluated => c.files_hash_reevaluated += 1,
            crate::model::CacheUse::None => {}
        }
        c.findings += f.findings.len() as u64;
        for x in &f.findings {
            *c.detections_by_provider.entry(x.provider.clone()).or_default() += 1;
        }
        *c.by_verdict.entry(label(&f.verdict)).or_default() += 1;
        *c.by_coverage.entry(label(&f.coverage)).or_default() += 1;
        for r in &f.reasons {
            *c.by_reason.entry(reason_key(r)).or_default() += 1;
        }
    }
    c
}

/// D-01: 1 if anything detected; else 2 if anything incomplete, the scan was interrupted
/// (files not reached were not scanned) or a requested duplicate analysis is incomplete; else
/// 0. Duplicates that were found do not count.
pub fn exit_code(c: &Counts, interrupted: bool, duplicates_incomplete: bool) -> (i32, &'static str) {
    if c.files_detected > 0 {
        (EXIT_DETECTED, "DETECTED")
    } else if c.files_incomplete > 0 || interrupted || duplicates_incomplete {
        (EXIT_INCOMPLETE, "INCOMPLETE")
    } else {
        (EXIT_COMPLETE_NO_MATCH, "COMPLETE_NO_MATCH")
    }
}

/// The exit code when the result `code` stands but could not be recorded (state database
/// unusable, record not committed): a detection keeps its code, anything else is an operational
/// failure. The report and the process both use this value.
pub fn exit_code_unrecorded(code: i32) -> i32 {
    if code == EXIT_DETECTED { code } else { EXIT_INTERNAL }
}

pub fn rule_summary(rules: &RuleSet) -> RuleSummary {
    RuleSummary {
        totals: rules.coverage.totals.clone(),
        unique_body_signatures: rules.patterns.sig_count() + rules.text_patterns.sig_count() + rules.html_patterns.sig_count(),
        unique_anchors: rules.patterns.anchor_count() + rules.text_patterns.anchor_count() + rules.html_patterns.anchor_count(),
        unique_hashes: rules.hashes.len(),
        by_provider: rules.coverage.by_provider.clone(),
        reconciled: rules.coverage.reconciled,
        load: rules.timings.clone(),
    }
}

/// Files emitted in the report: everything with `all`, otherwise only
/// detected / incomplete / error results (scanned NO_MATCH, policy skips and not-unpacked
/// containers are counted, with bounded path lists, in the coverage blocks).
pub fn select_files(files: Vec<FileResult>, all: bool) -> Vec<FileResult> {
    if all {
        return files;
    }
    files.into_iter().filter(|f| f.verdict == Verdict::Detected || f.is_incomplete()).collect()
}

/// Scope coverage of a scan (see [`ScopeCoverage`]).
pub fn scope_coverage(files: &[FileResult], interrupted: bool) -> ScopeCoverage {
    let mut s = ScopeCoverage {
        coverage: SCOPE_COMPLETE,
        policy_excluded: 0,
        policy_excluded_by_reason: BTreeMap::new(),
        policy_excluded_paths: Vec::new(),
        policy_excluded_paths_truncated: false,
        failed: 0,
        interrupted,
    };
    for f in files {
        match f.disposition {
            Disposition::Error => s.failed += 1,
            Disposition::Skipped => {
                // A skip is a policy exclusion by construction; its reason names the policy.
                let reason = f.reasons.iter().find(|r| r.is_policy_exclusion()).map(reason_key).unwrap_or_else(|| "policy".into());
                s.policy_excluded += 1;
                if s.policy_excluded_paths.len() < COVERAGE_PATHS_MAX {
                    s.policy_excluded_paths.push(ExcludedPath {
                        path: f.path.clone(),
                        path_hex: f.path_hex.clone(),
                        reason: reason.clone(),
                    });
                } else {
                    s.policy_excluded_paths_truncated = true;
                }
                *s.policy_excluded_by_reason.entry(reason).or_default() += 1;
            }
            Disposition::Scanned => {}
        }
    }
    s.coverage = if s.failed > 0 || interrupted {
        SCOPE_INCOMPLETE
    } else if s.policy_excluded > 0 {
        SCOPE_COMPLETE_WITHIN_POLICY
    } else {
        SCOPE_COMPLETE
    };
    s
}

/// Detection coverage of the scanned files (see [`DetectionCoverage`]).
pub fn detection_coverage(files: &[FileResult]) -> DetectionCoverage {
    let mut d = DetectionCoverage {
        coverage: DETECTION_COMPLETE,
        files_partial: 0,
        by_reason: BTreeMap::new(),
        containers_not_unpacked: 0,
        containers_by_format: BTreeMap::new(),
        container_paths: Vec::new(),
        container_paths_truncated: false,
    };
    for f in files.iter().filter(|f| f.disposition == Disposition::Scanned) {
        if f.coverage == Coverage::Partial {
            d.files_partial += 1;
            for r in f.reasons.iter().filter(|r| r.counts_as_incomplete()) {
                *d.by_reason.entry(reason_key(r)).or_default() += 1;
            }
        }
        if let Some(format) = f.container_format() {
            d.containers_not_unpacked += 1;
            *d.containers_by_format.entry(format.to_string()).or_default() += 1;
            if d.container_paths.len() < COVERAGE_PATHS_MAX {
                d.container_paths.push(f.path.clone());
            } else {
                d.container_paths_truncated = true;
            }
        }
    }
    d.coverage = if d.files_partial > 0 {
        DETECTION_PARTIAL
    } else if d.containers_not_unpacked > 0 {
        DETECTION_NOT_UNPACKED
    } else {
        DETECTION_COMPLETE
    };
    d
}

/// Rule coverage of a loaded rule set (see [`RuleCoverage`]). Exclusion lists are not rule
/// formats and are not listed.
pub fn rule_coverage(rules: &RuleSet) -> RuleCoverage {
    let mut rc = RuleCoverage {
        rules_received: 0,
        rules_active: 0,
        rules_suppressed: 0,
        rules_unsupported: 0,
        rules_invalid: 0,
        active_pct: 0.0,
        complete: true,
        formats_not_executed: Vec::new(),
        formats_partially_executed: Vec::new(),
    };
    for (format, g) in &rules.coverage.by_format {
        rc.rules_received += g.rules_received;
        rc.rules_active += g.rules_active;
        rc.rules_suppressed += g.rules_suppressed;
        rc.rules_unsupported += g.rules_unsupported;
        rc.rules_invalid += g.rules_invalid;
        if g.rules_received == 0 || matches!(format.as_str(), "ign" | "ign2") {
            continue;
        }
        if g.rules_active + g.rules_suppressed == 0 {
            rc.formats_not_executed.push(format.clone());
        } else if g.rules_active + g.rules_suppressed < g.rules_received {
            rc.formats_partially_executed.push(format.clone());
        }
    }
    rc.complete = rc.rules_active + rc.rules_suppressed >= rc.rules_received;
    rc.active_pct = if rc.rules_received == 0 { 0.0 } else { (rc.rules_active as f64 * 1000.0 / rc.rules_received as f64).round() / 10.0 };
    rc
}

/// Number of executable (active) rules in a loaded rule set. A scan with none is refused:
/// it could only ever report a clean result without having run any detection logic.
pub fn active_rules(rules: &RuleSet) -> u64 {
    rules.coverage.by_format.values().map(|g| g.rules_active).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Reason;

    #[test]
    fn incomplete_keys_are_the_report_reason_names_and_match_counts_as_incomplete() {
        let all = [
            Reason::SizeLimit,
            Reason::ChangedDuringScan,
            Reason::PermissionDenied,
            Reason::IoError("x".into()),
            Reason::YaraTimeout,
            Reason::MatchBudget,
            Reason::HashIncomplete,
            Reason::SparseHoleBudget,
            Reason::YaraError("x".into()),
            Reason::ContentIncomplete,
            Reason::ContainerNotUnpacked("gzip".into()),
            Reason::Symlink,
            Reason::NotRegularFile("fifo".into()),
            Reason::OtherMount,
            Reason::OwnRuleFile,
            Reason::PseudoFilesystem("proc".into()),
        ];
        let mut keys = Vec::new();
        for r in &all {
            assert_eq!(r.incomplete_key().is_some(), r.counts_as_incomplete(), "{r:?}");
            if let Some(k) = r.incomplete_key() {
                assert_eq!(k, reason_key(r), "{r:?}");
                keys.push(k);
            }
        }
        assert_eq!(keys, INCOMPLETE_REASONS, "the fixed set lists every incomplete reason once, in order");
    }

    #[test]
    fn the_version_of_bundled_rules_is_read_from_the_snapshot_id_only() {
        let v = bundled_version("bundled-20260102-0123456789ab-0a1b2c3d");
        assert_eq!(v, Some(("0123456789ab".into(), "2026-01-02".into())));
        for id in [
            "20260102T030405678Z-1",
            "bundled-",
            "bundled-20260102",
            "bundled-20260102-0123456789ab",
            "bundled-2026010-0123456789ab-0a1b2c3d",
            "bundled-20260102-notahexvalue-0a1b2c3d",
            "bundled-20260102-0123456789ab-0a1b2c3d-x",
        ] {
            assert_eq!(bundled_version(id), None, "{id}");
        }
    }

    #[test]
    fn increases_list_new_and_grown_reasons_only() {
        let m = |v: &[(&str, u64)]| v.iter().map(|(k, n)| (k.to_string(), *n)).collect::<BTreeMap<_, _>>();
        let prev = m(&[("size_limit", 89), ("permission_denied", 1), ("io_error", 0)]);
        assert!(incomplete_increases(&m(&[("size_limit", 89), ("permission_denied", 1)]), &prev).is_empty(), "stable");
        assert!(incomplete_increases(&m(&[("size_limit", 80), ("permission_denied", 0)]), &prev).is_empty(), "decrease");
        let up = incomplete_increases(&m(&[("size_limit", 90), ("permission_denied", 1), ("io_error", 2)]), &prev);
        assert_eq!(
            up,
            [
                IncompleteIncrease { reason: "io_error".into(), previous: 0, current: 2 },
                IncompleteIncrease { reason: "size_limit".into(), previous: 89, current: 90 },
            ]
        );
    }
}
