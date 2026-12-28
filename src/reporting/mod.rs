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

pub mod baseline;
pub mod cms_integrity;
pub mod compare;
pub mod details;
pub mod escape;
pub mod html;
pub mod observations;
pub mod operator;
pub mod other;
pub mod php_analysis;
mod resources;
pub mod totals;

use std::collections::BTreeMap;

use serde::Serialize;

use crate::generation::eligibility::{Eligibility, NotUsed, ProviderState, Warning};
use crate::model::{FileResult, INCOMPLETE_REASONS};
use crate::signatures::{CoverageTotals, LoadTimings, RuleSet};
use other::OtherFindings;

use totals::Totals;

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
/// `content_incomplete` reasons; and `exit_code` can be 4 (every other 0.5 field is unchanged). 0.7 adds `resources`,
/// `signatures.not_used`, `signatures.warnings`, `signatures.provider_states`, `signatures.excluded_providers`, `overview.statements`, `detection_coverage.providers_not_used`, `interrupted.reason`, the reasons `deadline_reached`, `stalled_timeout`, `adapter_budget` and `network_filesystem` and, only with
/// `scan --observations`, the block `observations`. The PHP analysis adds the block `php_analysis`, `options.php_analysis`,
/// the verdict and the result `SUSPICIOUS`, `suspicious` of a file, `files_suspicious` and `files_to_review` (null: the
/// analysis was off, so the number is not known), `counts.detection_status` and the reason `php_analysis_incomplete`. The EICAR
/// test file adds the verdict and the result `TEST_FILE`, `files_test` and `test_file` of a file. Findings that are
/// not malware: `other_findings` of a file, `class` of a finding, `counts.other_findings`, `summary.files_other_findings`. Scans that did not start: `postponed_scans`. FUSE file systems that
/// were entered: `fuse_entered` (every 0.6 field is unchanged).
/// Shape: docs/schemas/scan-report.schema.json.
pub const REPORT_SCHEMA_VERSION: &str = "0.7";

/// Exit codes (D-01 / ADR-011): a finding takes precedence over incompleteness.
pub const EXIT_COMPLETE_NO_MATCH: i32 = 0;
/// A rule matched, or the PHP analysis has a strong finding: files to review.
pub const EXIT_REVIEW: i32 = 1;
pub const EXIT_INCOMPLETE: i32 = 2;
pub const EXIT_CONFIG: i32 = 3;
/// Unexpected internal failure (defect). Never a configuration error, never a result (ADR-036).
pub const EXIT_INTERNAL: i32 = 4;
/// Only with `scan --baseline --fail-on-change`, and only instead of 0.
pub const EXIT_CHANGED: i32 = 5;

/// Exit-code table `(code, name, meaning)`: the single source of the exit-code documentation
/// (docs/reference/exit-codes.md and the man page EXIT STATUS section are generated from it).
pub const EXIT_CODES: &[(i32, &str, &str)] = &[
    (
        EXIT_COMPLETE_NO_MATCH,
        "COMPLETE_NO_MATCH",
        "Scan: no malware rule matched, the PHP analysis has no strong finding and no file of the scanned scope was left incomplete. \
         Other findings (rules for possibly unwanted programs, vulnerable versions or spam) do not change any exit code: read \
         `counts.other_findings` and look at these files. Policy exclusions (other mounts, pseudo \
         filesystems, symlinks below a root, non-regular files), containers whose members were not unpacked and received rules that were not \
         executed (unsupported or invalid) do not change this code; they are counted in the report (`scope_coverage`, \
         `detection_coverage`, `rule_coverage`) and named on its result line. Any other command: success.",
    ),
    (
        EXIT_REVIEW,
        "DETECTED, SUSPICIOUS or TEST_FILE",
        "Scan: there are files to review. `DETECTED`: at least one malware rule matched. `SUSPICIOUS`: no malware rule matched, but the PHP analysis \
         has a strong finding: request data, decoded data or remote content is run as code, or the code that runs is hidden in a ZIP \
         archive or behind an encoded path. `TEST_FILE`: only the EICAR test file was found. It is harmless and ends with 1 so that \
         it tests the whole alarm chain, for example cron, mail and monitoring. The field `result` of the report says which. \
         Takes precedence over 2 and 4: these files are reported even when coverage is incomplete, when the scan was interrupted \
         or when the result could not be persisted (the persistence failure is then reported separately on stderr as \
         `OPERATIONAL FAILURE`). Changed in 0.3.0: before, 1 meant only that a rule matched. A script that acts on detections alone \
         must read `counts.files_detected`; `--no-php-analysis` switches the analysis off.",
    ),
    (
        EXIT_INCOMPLETE,
        "INCOMPLETE",
        "Scan: no malware rule matched and nothing is suspicious, but at least one file was not fully scanned (unreadable, vanished or changed, \
         one of several given paths does not exist, size limit, work budget, PHP code that was not analysed to its end; a container that was not unpacked does not count), or the scan was interrupted (SIGINT/SIGTERM) \
         or reached its time limit (`--max-duration`) before it reached every file; this is NOT a clean result. The reasons are counted per reason in \
         `counts.incomplete_by_reason`; for routine, stable reasons monitor the per-reason change (`report health`, \
         `imvscan_last_scan_incomplete_increase`) rather than this code alone. \
         With `--duplicates` also when the duplicate analysis is incomplete (`duplicates.complete` is false). Duplicates \
         themselves never change the exit code. \
         With `--baseline` also when an object could not be compared (`baseline_integrity.complete` is false), for example because \
         a mount is missing. Differences do not change the exit code without `--fail-on-change`. \
         Also when a provider may not be used now (expired, revoked, or not authorized) \
         and its rules are in the active generation, or it is a commercial provider that is switched on: the \
         scan runs with all other rules and names the provider (`signatures.not_used`). Results are regular again when its record is \
         valid, or when it is switched off (`enabled = false`) and `imvscan signatures compile` has run. A licence \
         that ends soon and old rules are warnings and do not change the exit code. \
         Also a scan that did not start because another scan is running (`limits.coordination` is `exclusive`, the default): stderr says \
         `DEFERRED` with the reason, there is no report and no scan record. The same when the disk has no room for the report \
         and the record of the scan (reason `disk`): `imvscan status` names such scans until a later one has covered the same directories. And for `feeds import` and `baseline create` below `limits.disk_defer_percent`. \
         Also a scan that did not start because the server was too busy (reason `pressure`, only with `governor.preset = \"auto\"`). \
         Also `signatures compile`, `signatures activate`, `signatures rollback`, `signatures verify`, `db check` and \
         `report health --full-verify` when another job was still running after a wait of 10 minutes, or, only with `auto`, when they ended early \
         because the server was too busy for too long or memory was almost used up: there is no result. \
         Also `selftest` when a signal interrupted it. \
         Also `maintenance run` when another maintenance run is active: nothing was done. \
         Also `rules coverage` when the rule accounting does not reconcile.",
    ),
    (
        EXIT_CONFIG,
        "CONFIG",
        "Configuration, argument or prerequisite error (e.g. the state database has a newer schema than this build, a schema \
         migration was refused because a scan job is still running, there is no active signature generation, a compile or an import does not fit on the disk, another process \
         was still preparing the rules after two minutes, the rule set \
         has no executable rule, no rule of the active generation may be used now, a generation to activate or to roll back to \
         contains rules of a provider that may not be used now, none of the given scan paths exists, a baseline does not exist or its seal does not match, the name of a new baseline is in use, or a scan root is on a pseudo filesystem such as proc or sysfs); no scan result \
         was produced and nothing was changed. \
         Also `config validate` (invalid), `db check` (problems), `doctor` and `report health` (a check failed; before the first scan, `report health` also when the rules are not prepared yet), `metrics validate` (errors), \
         `maintenance run` (it names a new failure of a scan, once, a scan is expected but the scan history is switched off, or the state database is missing or needs a migration), \
         `selftest` (no temporary directory, or the installed rules cannot be used).",
    ),
    (
        EXIT_INTERNAL,
        "INTERNAL",
        "Internal or operational I/O failure (a defect, or e.g. the state database or report could not be written, or a schema \
         migration failed and was rolled back: not enough free space, backup or validation failure; the message names the kept \
         backup). \
         Nothing is recorded as complete; the failure is reported on stderr as `OPERATIONAL FAILURE` or `INTERNAL FAILURE`. \
         A scan that ends with `INTERNAL FAILURE` has no result, so it ends with 4 and never with 1, also if it had found something: \
         stderr then names the number of files with saved findings and the command that shows them. This differs from a finished scan \
         whose result only could not be saved: with files to review it ends with 1. \
         Also `selftest` when a step of the scanner failed, and `help --json` when a command has no status declaration.",
    ),
    (
        EXIT_CHANGED,
        "CHANGED",
        "Only `scan --baseline NAME --fail-on-change`: the scan would end with 0, but an object is new, missing or different from the \
         baseline. It is no detection; `result` in the report stays `COMPLETE_NO_MATCH`. The codes 1, 2, 3 and 4 have precedence.",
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

/// A value that the build did not record.
pub const UNKNOWN: &str = "UNKNOWN";

/// What this program was built from. `packaging/build.sh` sets the values for the compiler and writes the same
/// ones into BUILD-PROVENANCE. A build without them says UNKNOWN; nothing is asked or guessed while the program runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BuildIdentity {
    pub commit: &'static str,
    pub tree_identity: &'static str,
    /// CLEAN: built from exactly this commit. DIRTY: from changed files.
    pub build_state: &'static str,
    pub target: &'static str,
    pub compiler: &'static str,
    pub profile: &'static str,
}

pub fn build_identity() -> BuildIdentity {
    BuildIdentity::of(
        option_env!("IMVSCAN_BUILD_COMMIT"),
        option_env!("IMVSCAN_BUILD_TREE"),
        option_env!("IMVSCAN_BUILD_STATE"),
        [option_env!("IMVSCAN_BUILD_TARGET"), option_env!("IMVSCAN_BUILD_COMPILER"), option_env!("IMVSCAN_BUILD_PROFILE")],
    )
}

type Recorded = Option<&'static str>;

impl BuildIdentity {
    /// A value of another form than expected is UNKNOWN too.
    fn of(commit: Recorded, tree: Recorded, state: Recorded, [target, compiler, profile]: [Recorded; 3]) -> Self {
        let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let line = |v: Recorded| v.filter(|s| !s.trim().is_empty() && !s.contains(char::is_control)).unwrap_or(UNKNOWN);
        let commit = commit.filter(|s| hex(s, 40)).unwrap_or(UNKNOWN);
        BuildIdentity {
            commit,
            tree_identity: tree.filter(|s| s.strip_prefix("t2-").is_some_and(|h| hex(h, 16))).unwrap_or(UNKNOWN),
            // Without a commit there is nothing that the files could be equal to.
            build_state: state.filter(|s| commit != UNKNOWN && ["CLEAN", "DIRTY"].contains(s)).unwrap_or(UNKNOWN),
            target: line(target),
            compiler: line(compiler),
            profile: line(profile),
        }
    }

    /// For the short version line: the start of the commit, and the state if it is not CLEAN.
    pub fn short(&self) -> String {
        match (self.commit, self.build_state) {
            (UNKNOWN, _) => format!("commit {UNKNOWN}"),
            (c, "CLEAN") => format!("commit {}", &c[..12]),
            (c, state) => format!("commit {} {state}", &c[..12]),
        }
    }

    /// The lines of `version --verbose`. BUILD-PROVENANCE starts with exactly these lines.
    pub fn text(&self) -> String {
        format!(
            "Product: {PRODUCT}\nVersion: {}\nCommit: {}\nTree identity: {}\nBuild state: {}\nTarget: {}\nCompiler: {}\nProfile: {}",
            build_info().engine_version,
            self.commit,
            self.tree_identity,
            self.build_state,
            self.target,
            self.compiler,
            self.profile
        )
    }
}

pub const PRODUCT: &str = "iMVScan (imvscan)";

/// `v` may stand in a printed command. A reader copies such a command into a shell, often as root, and a path can be chosen by the
/// owner of a website. So nothing is quoted: only plain characters, and no value that a program takes for an option.
fn plain_value(v: &str) -> bool {
    !v.is_empty() && !v.starts_with('-') && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+,:@%=".contains(&b))
}

/// The command `words` with `value` at its end: the only way to print a command with a value that is not a part of the program
/// (tests/status_views.rs). For a value that is not plain its `name` stands there, such as DIRECTORY.
pub fn command(words: &str, value: &str, name: &str) -> String {
    format!("{words} {}", if plain_value(value) { value } else { name })
}

/// The command that scans `paths`, and the paths that DIRECTORY stands for in it: to be shown on lines of their own, as data.
pub fn scan_command(paths: &[String]) -> (String, &[String]) {
    if !paths.is_empty() && paths.iter().all(|p| plain_value(p)) {
        (paths.iter().fold("imvscan scan".to_string(), |c, p| command(&c, p, "")), &[])
    } else {
        (command("imvscan scan", "", "DIRECTORY"), paths)
    }
}

/// How the program was started, for the end of a text: the commands in the texts are always written with `imvscan`. A value that is not
/// plain gets a line of its own, as data.
pub fn started_text(program: &str, root: &str) -> String {
    let mut s = String::from("\nIn these commands imvscan stands for: ");
    s += &command(&format!("{} --root", if plain_value(program) { program } else { "PROGRAM" }), root, "ROOT");
    s.push('\n');
    for (name, v) in [("PROGRAM", program), ("ROOT", root)] {
        if !plain_value(v) {
            s += &format!("{name}: {}\n", escape::field(v));
        }
    }
    s
}

/// An error text in plain words: a path without the quotation marks and escapes of the program language,
/// "Permission denied: PATH", and no number of the system error.
pub fn plain(s: &str) -> String {
    const NUMBER: &str = " (os error ";
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("\"/") {
        out += &rest[..i];
        rest = &rest[i + 1..];
        let mut path = String::new();
        let mut escaped = false;
        let Some(end) = rest.find(|c: char| {
            let ends = c == '"' && !escaped;
            if !ends && (escaped || c != '\\') {
                // Any other escape stays as it is: a control character never gets to the terminal.
                if escaped && !matches!(c, '"' | '\'' | '\\') {
                    path.push('\\');
                }
                path.push(c);
            }
            escaped = c == '\\' && !escaped;
            ends
        }) else {
            out.push('"');
            break;
        };
        rest = &rest[end + 1..];
        match rest.strip_prefix(": Permission denied") {
            Some(r) => {
                out += &format!("Permission denied: {path}");
                rest = r;
            }
            None => out += &path,
        }
    }
    out += rest;
    while let Some(i) = out.find(NUMBER) {
        let tail = out[i + NUMBER.len()..].trim_start_matches(|c: char| c.is_ascii_digit());
        let Some(tail) = tail.strip_prefix(')').map(String::from) else { break };
        out.truncate(i);
        out += &tail;
    }
    out
}

/// The result of a scan in words for people. The JSON value stays.
pub fn result_word(result: &str) -> &str {
    match result {
        "COMPLETE_NO_MATCH" => "NO MATCH",
        "TEST_FILE" => "TEST FILE",
        other => other,
    }
}

/// The first line of every output for people: `imvscan` and `imvscan-update`, text and page. Programs never get it: not in JSON,
/// metrics, completions, man pages or `--version`.
pub fn product_line() -> String {
    format!("iMVScan {} Preview - Linux malware scanner, read-only", build_info().engine_version)
}

/// Version, platform and commit, as `version` and `imvscan-update --version` show them.
pub fn version_text() -> String {
    let b = build_info();
    format!("{} ({}, {}, yara={}, {})", b.engine_version, b.arch, b.libc, b.yara_mode, build_identity().short())
}

/// Files per detection status ([`crate::model::DetectionStatus`]): every file is in exactly one of them.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct StatusCounts {
    pub detected: u64,
    /// None: the PHP analysis was off, so the number is not known.
    pub suspicious: Option<u64>,
    /// Only the EICAR test file.
    pub test_file: u64,
    pub no_detection: u64,
    pub not_scanned: u64,
    pub error: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Counts {
    pub files_discovered: u64,
    pub files_scanned: u64,
    pub files_skipped: u64,
    pub files_incomplete: u64,
    pub files_error: u64,
    pub files_detected: u64,
    /// Files with a strong finding of the PHP analysis and no rule match; never part of
    /// `files_detected`. None: the analysis was off, so the number is not known (never 0).
    pub files_suspicious: Option<u64>,
    /// EICAR test files. Never counted as detected, as a finding or for a provider; a file that another
    /// rule matched too is in both numbers.
    pub files_test: u64,
    /// Results reused from the incremental cache (file not read).
    pub files_cache_hit: u64,
    /// Cached results with hash rules re-evaluated from stored digests (file not read).
    pub files_hash_reevaluated: u64,
    /// Matches of malware rules.
    pub findings: u64,
    /// Matches of all other rules; never part of the numbers above.
    pub other_findings: OtherFindings,
    /// Detection attribution: findings per provider (not detection effectiveness).
    pub detections_by_provider: BTreeMap<String, u64>,
    pub detection_status: StatusCounts,
    pub by_verdict: BTreeMap<String, u64>,
    pub by_coverage: BTreeMap<String, u64>,
    pub by_reason: BTreeMap<String, u64>,
    /// Incomplete files per reason: every key of [`INCOMPLETE_REASONS`], zeros included. A file
    /// with several reasons counts once under each. Not-unpacked containers are not incomplete
    /// (`detection_coverage.containers_not_unpacked`); policy exclusions neither
    /// (`scope_coverage`).
    pub incomplete_by_reason: BTreeMap<String, u64>,
}

impl Counts {
    /// Detected and suspicious files. The only place where the two are added.
    pub fn files_to_review(&self) -> u64 {
        self.files_detected + self.files_suspicious.unwrap_or(0)
    }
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
    /// None: not known, the PHP analysis was off.
    pub files_suspicious: Option<u64>,
    /// Detected and suspicious files together, at least this many when `files_suspicious` is None.
    pub files_to_review: u64,
    /// Files with other findings. Never part of the numbers above; the result does not depend on them.
    pub files_other_findings: u64,
    /// EICAR test files (harmless).
    pub files_test: u64,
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
        files_suspicious: c.files_suspicious,
        files_to_review: c.files_to_review(),
        files_other_findings: c.other_findings.files,
        files_test: c.files_test,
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
    /// Providers whose rules this scan did not use because they may not be used now: those in the
    /// generation, and commercial ones that are switched on. Not empty: the result is at best INCOMPLETE.
    pub not_used: Vec<NotUsed>,
    /// What else there is to say about a provider (a licence that ends soon, old data, no data yet).
    pub warnings: Vec<Warning>,
    /// Known end of the licence, age of the data and availability of each provider: separate
    /// states, for the providers of the generation and those that are switched on.
    pub provider_states: Vec<ProviderState>,
    /// Providers with settings or data that were left out when the generation was compiled.
    pub excluded_providers: Vec<crate::generation::Excluded>,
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
pub fn bundled_version(id: &str) -> Option<(String, String)> {
    let mut parts = id.strip_prefix("bundled-")?.split('-');
    let (date, revision, digest) = (parts.next()?, parts.next()?, parts.next()?);
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    if parts.next().is_some() || date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) || !hex(revision) || !hex(digest) {
        return None;
    }
    Some((revision.to_string(), format!("{}-{}-{}", &date[..4], &date[4..6], &date[6..])))
}

pub fn signatures(rules: &RuleSet, manifest: Option<&crate::generation::GenManifest>, eligibility: Eligibility) -> Signatures {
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
        not_used: eligibility.not_used,
        warnings: eligibility.warnings,
        provider_states: eligibility.states,
        excluded_providers: manifest.map(|m| m.excluded_providers.clone()).unwrap_or_default(),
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

pub fn metrics(files: &[FileResult], t: Timing) -> Metrics {
    Totals::of(files).metrics(t)
}

/// FUSE file systems below the scanned directories that were scanned: how many, and the first [`FuseEntered::NAMED`] paths.
#[derive(Debug, Default, Clone, Serialize, serde::Deserialize)]
pub struct FuseEntered {
    pub file_systems: u64,
    pub paths: Vec<String>,
}

impl FuseEntered {
    const NAMED: usize = 10;

    pub fn add(&mut self, path: &std::path::Path) {
        self.file_systems += 1;
        if self.paths.len() < Self::NAMED {
            self.paths.push(path.to_string_lossy().into_owned());
        }
    }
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
    /// Given paths that do not exist. Each is also an error in `files`, so the scan is incomplete.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_paths: Vec<String>,
    /// Scans before this one that did not start (DEFERRED), for directories that no scan had covered since. Only when there are any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postponed_scans: Option<crate::state::postponed::Open>,
    /// FUSE file systems below the scanned directories that were scanned too. Only when there are any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fuse_entered: Option<FuseEntered>,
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
    /// Resources of the job: workers, time limit, coordination and the separate times.
    pub resources: crate::governor::ResourceReport,
    /// A local baseline that was made or compared; present only when requested. Never a detection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_integrity: Option<crate::intel::baseline::Report>,
    /// WordPress, Joomla, Drupal and PrestaShop compared with a reference; present only when requested. Never a detection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cms_integrity: Option<crate::intel::cms::Report>,
    /// Exact duplicate files; present only when they were requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<crate::intel::duplicates::DuplicateReport>,
    /// Only when an earlier comparable scan detected something and its report can be read: which of
    /// those files this scan did not find, and could not check as far as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_detections: Option<compare::PreviousDetections>,
    /// Unusual places and names of files; present only when requested. Never a detection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observations: Option<crate::intel::context::Report>,
    /// Structures in PHP code; absent when the analysis was off. Never a detection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub php_analysis: Option<crate::intel::php::Report>,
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
/// INCOMPLETE) or the rules of an expected provider were not used; otherwise NOT_UNPACKED when some containers were scanned as their outer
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
    /// Providers whose rules were not applied to any file, because they may not be used now.
    pub providers_not_used: Vec<String>,
}

impl DetectionCoverage {
    /// The coverage is not complete without the rules of these providers.
    pub fn without_providers(mut self, not_used: &[NotUsed]) -> Self {
        self.providers_not_used = not_used.iter().map(|n| n.provider.clone()).collect();
        if !not_used.is_empty() {
            self.coverage = DETECTION_PARTIAL;
        }
        self
    }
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
    /// The stop code: the signal number (2 SIGINT, 15 SIGTERM), or a number above 65535 for a
    /// limit of the scan, which `reason` names.
    pub code: usize,
    /// `cancelled` (a signal) or the limit that stopped the scan (`deadline`).
    pub reason: &'static str,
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

/// `analysed`: the PHP analysis was on. Otherwise the number of suspicious files is not known.
pub fn counts(files: &[FileResult], analysed: bool) -> Counts {
    Totals::of(files).finish(analysed, false).0
}

/// D-01: 1 if anything is detected or, each with a result of its own, suspicious or a test file; else 2 if anything incomplete,
/// the scan was interrupted (files not reached were not scanned) or a part of the analysis is missing (a requested duplicate
/// analysis is incomplete, rules of a provider may not be used); else 0. Duplicates that were found do
/// not count.
pub fn exit_code(c: &Counts, interrupted: bool, analysis_incomplete: bool) -> (i32, &'static str) {
    if c.files_detected > 0 {
        (EXIT_REVIEW, "DETECTED")
    } else if c.files_suspicious.is_some_and(|n| n > 0) {
        (EXIT_REVIEW, "SUSPICIOUS")
    } else if c.files_test > 0 {
        (EXIT_REVIEW, "TEST_FILE")
    } else if c.files_incomplete > 0 || interrupted || analysis_incomplete {
        (EXIT_INCOMPLETE, "INCOMPLETE")
    } else {
        (EXIT_COMPLETE_NO_MATCH, "COMPLETE_NO_MATCH")
    }
}

/// The exit code when the result `code` stands but could not be recorded (state database
/// unusable, record not committed): files to review keep their code, anything else is an operational
/// failure. The report and the process both use this value.
pub fn exit_code_unrecorded(code: i32) -> i32 {
    if code == EXIT_REVIEW { code } else { EXIT_INTERNAL }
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
/// detected / suspicious / test-file / incomplete / error results and files with other findings (scanned NO_MATCH, policy skips and not-unpacked
/// containers are counted, with bounded path lists, in the coverage blocks).
pub fn select_files(files: Vec<FileResult>, all: bool) -> Vec<FileResult> {
    if all {
        return files;
    }
    files.into_iter().filter(|f| f.is_reported() || f.test_file.is_some() || f.is_incomplete()).collect()
}

/// Scope coverage of a scan (see [`ScopeCoverage`]).
pub fn scope_coverage(files: &[FileResult], interrupted: bool) -> ScopeCoverage {
    Totals::of(files).finish(false, interrupted).1
}

/// The report as JSON with a newline at its end, written piece by piece.
pub fn write_json(r: &ScanReport, mut w: &mut dyn std::io::Write) -> std::io::Result<()> {
    serde_json::to_writer_pretty(&mut w, r)?;
    w.write_all(b"\n")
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

    #[test]
    fn an_error_becomes_plain_words() {
        for (from, to) in [
            (r#"it stopped: "/v/a b/db": Permission denied (os error 13)"#, "it stopped: Permission denied: /v/a b/db"),
            (r#"untrusted application path: "/v/x" is a symlink"#, "untrusted application path: /v/x is a symlink"),
            (r#""/v/\"q\\r\u{1b}": No such file or directory (os error 2); more"#, r#"/v/"q\r\u{1b}: No such file or directory; more"#),
            (r#"a "word" and "/open"#, r#"a "word" and "/open"#),
            ("text (os error x)", "text (os error x)"),
        ] {
            assert_eq!(plain(from), to);
        }
    }

    #[test]
    fn only_plain_values_stand_in_a_command() {
        for v in ["/srv/www/a-b_c.d", "a", "/x,y+z@1:2%3=4"] {
            assert_eq!(command("imvscan scan", v, "DIRECTORY"), format!("imvscan scan {v}"));
        }
        for v in [
            "",
            "-rf",
            "--root",
            "/a b",
            "/it's",
            "/a;b",
            "/a`b",
            "/$(b)",
            "/a\nb",
            "/a\\b",
            "/a*",
            "~",
            "/a&b",
            "/a|b",
            "/a>b",
            "/ά",
            "/\u{202e}a",
            "/a\"b",
            "/!1",
            "/#a",
        ] {
            assert_eq!(command("imvscan scan", v, "DIRECTORY"), "imvscan scan DIRECTORY", "{v:?}");
            let (paths, shown) = (["/srv".to_string(), v.to_string()], ["/srv".to_string(), v.to_string()]);
            assert_eq!(scan_command(&paths), ("imvscan scan DIRECTORY".into(), &shown[..]));
        }
        assert_eq!(scan_command(&["/a".into(), "/b".into()]), ("imvscan scan /a /b".into(), &[][..]));
    }

    #[test]
    fn the_start_of_the_program_is_named_with_plain_values_only() {
        assert_eq!(
            started_text("./usr/bin/imvscan", "/opt/a"),
            "\nIn these commands imvscan stands for: ./usr/bin/imvscan --root /opt/a\n"
        );
        assert_eq!(
            started_text("./b in/imvscan", "/x';y\nz"),
            "\nIn these commands imvscan stands for: PROGRAM --root ROOT\nPROGRAM: ./b in/imvscan\nROOT: /x';y\\x0az\n"
        );
    }
    use crate::model::{Disposition, Reason};

    #[test]
    fn the_build_identity_is_recorded_or_unknown() {
        const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
        const TREE: &str = "t2-0123456789abcdef";
        let rest = [Some("x86_64-unknown-linux-musl (static)"), Some("rustc 1"), Some("release")];
        let id = BuildIdentity::of(Some(COMMIT), Some(TREE), Some("CLEAN"), rest);
        assert_eq!((id.commit, id.tree_identity, id.build_state), (COMMIT, TREE, "CLEAN"));
        assert_eq!(id.short(), "commit 0123456789ab");
        assert!(id.text().contains(&format!("\nCommit: {COMMIT}\nTree identity: {TREE}\nBuild state: CLEAN\nTarget: x86_64")));
        assert_eq!(BuildIdentity::of(Some(COMMIT), Some(TREE), Some("DIRTY"), rest).short(), "commit 0123456789ab DIRTY");
        // The state is not known: that is said, never left out.
        assert_eq!(BuildIdentity::of(Some(COMMIT), None, None, rest).short(), "commit 0123456789ab UNKNOWN");
        let none = BuildIdentity::of(None, None, None, [None; 3]);
        let all = [none.commit, none.tree_identity, none.build_state, none.target, none.compiler, none.profile];
        assert_eq!(all, [UNKNOWN; 6]);
        assert_eq!(none.short(), "commit UNKNOWN");
        // Neither a clean state without a commit, nor a value of another form.
        assert_eq!(BuildIdentity::of(None, Some(TREE), Some("CLEAN"), rest).build_state, UNKNOWN);
        for bad in ["", "main", "0123456789AB", "0123456789abcdef0123456789abcdef0123456g"] {
            let id = BuildIdentity::of(Some(bad), Some(bad), Some("clean"), [Some(" "), Some("a\nb"), Some("")]);
            assert_eq!(id, none, "{bad:?}");
        }
    }

    /// The last argument is a part of the analysis that is missing although every file was read: a
    /// duplicate analysis, or a provider whose rules were not used.
    #[test]
    fn a_missing_part_of_the_analysis_never_hides_a_finding() {
        let c = |detected, suspicious| Counts { files_detected: detected, files_suspicious: suspicious, ..Counts::default() };
        assert_eq!(exit_code(&c(0, Some(0)), false, true), (2, "INCOMPLETE"));
        assert_eq!(exit_code(&c(0, None), false, true), (2, "INCOMPLETE"));
        assert_eq!(exit_code(&c(1, Some(0)), false, true), (1, "DETECTED"));
        assert_eq!(exit_code(&c(0, Some(1)), false, true), (1, "SUSPICIOUS"));
        assert_eq!(exit_code(&c(0, Some(1)), true, true), (1, "SUSPICIOUS"));
        assert_eq!(exit_code(&c(0, Some(0)), false, false), (0, "COMPLETE_NO_MATCH"));
        // A test file never hides a real result, and alone it is neither detected nor suspicious.
        let t = |detected, suspicious| Counts { files_test: 1, ..c(detected, suspicious) };
        assert_eq!(exit_code(&t(1, Some(1)), false, false), (1, "DETECTED"));
        assert_eq!(exit_code(&t(0, Some(1)), false, false), (1, "SUSPICIOUS"));
        assert_eq!(exit_code(&t(0, Some(0)), false, true), (1, "TEST_FILE"));
        assert_eq!(exit_code(&t(0, None), true, false), (1, "TEST_FILE"));
    }

    #[test]
    fn every_file_has_one_detection_status() {
        let file = |d, reasons: Vec<Reason>, read| {
            let incomplete = reasons.iter().any(Reason::counts_as_incomplete);
            FileResult::new("/a".into(), false, 1, d, reasons, vec![], incomplete, read)
        };
        let mut test = file(Disposition::Scanned, vec![], 1);
        test.set_eicar();
        let files = [
            file(Disposition::Scanned, vec![], 1),
            file(Disposition::Scanned, vec![Reason::SizeLimit], 0),
            file(Disposition::Scanned, vec![Reason::ContainerNotUnpacked("gzip".into())], 1),
            file(Disposition::Skipped, vec![Reason::Symlink], 0),
            file(Disposition::Error, vec![Reason::PermissionDenied], 0),
            test,
        ];
        let want = StatusCounts { detected: 0, suspicious: Some(0), test_file: 1, no_detection: 1, not_scanned: 3, error: 1 };
        assert_eq!(counts(&files, true).detection_status, want);
        assert_eq!(counts(&files, false).detection_status, StatusCounts { suspicious: None, ..want }, "off: not known, never 0");
    }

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
            Reason::DeadlineReached,
            Reason::StalledTimeout,
            Reason::AdapterBudget("cpu_ms".into()),
            Reason::YaraError("x".into()),
            Reason::ContentIncomplete,
            Reason::PhpAnalysisIncomplete("input".into()),
            Reason::ContainerNotUnpacked("gzip".into()),
            Reason::Symlink,
            Reason::NotRegularFile("fifo".into()),
            Reason::OtherMount,
            Reason::OwnRuleFile,
            Reason::PseudoFilesystem("proc".into()),
            Reason::NetworkFilesystem("nfs".into()),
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
