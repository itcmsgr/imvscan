// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Report, stats, status and doctor commands derived from persisted canonical reports and state records
// Implements: ADR-043, ADR-044
//
// meta:type="cli"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="output"
//
// Assisted-by: Claude Code (Anthropic) — report categories, health and doctor checks implementation
// Assisted-by: Claude Code (Anthropic) — read-only doctor checks and liveness-aware health
// Assisted-by: Claude Code (Anthropic) — escaped human report output
// Assisted-by: Claude Code (Anthropic) — bounded default health, full verification option and incomplete-reason comparison
// Assisted-by: Claude Code (Anthropic) — migration state in health and status, NO_BASELINE info level
// Assisted-by: Claude Code (Anthropic) — file coverage next to the verdict in report, status, stats and health
// Assisted-by: Claude Code (Anthropic) — administrator summary, comparison and HTML commands
// =============================================================================
//! Report, stats, status and doctor commands.
//!
//! Report categories and their single source:
//! | category     | command                    | derived from                                  |
//! |--------------|----------------------------|-----------------------------------------------|
//! | summary      | `report latest` / `show`   | persisted canonical report                    |
//! | history      | `report list`              | scan records (state DB)                       |
//! | detections   | `report detections`        | persisted canonical report (`files[].findings`)|
//! | changes      | `report compare`           | persisted reports of two comparable scans     |
//! | page         | `report html`              | persisted canonical report, as `latest`       |
//! | coverage     | `report coverage`          | persisted canonical report (counts, reasons)  |
//! | performance  | `report performance`       | persisted canonical report (`metrics`)        |
//! | feeds        | `report feeds`             | active generation manifest + feed registry    |
//! | health       | `report health`            | state DB, generation, metrics snapshot        |
//!
//! `report health` is bounded by default: metadata checks only, no generation
//! source body is read and no database integrity scan runs; `--full-verify` adds both and the
//! output always states which verification ran.
//! Nothing is recomputed from the filesystem; an INCOMPLETE scan is never shown as clean.
//! Every command here is read-only: the state database is opened with `Db::open_read`
//! (no file is created or written) and `doctor` checks directories without writing.
//! A `running` record is shown as running only while its process is proven alive
//! (`state::job_liveness`); otherwise it is shown as stale or unverified.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use clap::Subcommand;
use serde_json::{Value, json};

use imvscan::generation;
use imvscan::generation::eligibility::Evaluator;
use imvscan::model::TEST_FILE_LABEL;
use imvscan::platform::paths::Paths;
use imvscan::reporting::{EXIT_CONFIG, FILE_COVERAGE_COMPLETE, FILE_COVERAGE_PARTIAL, FILE_COVERAGE_UNKNOWN, file_coverage};
use imvscan::reporting::{command, scan_command};
use imvscan::scanjob;
use imvscan::state::early::Uncovered;
use imvscan::state::{Db, JobLiveness, ScanRow, job_liveness};

use imvscan::reporting::compare::{self, Comparison};
use imvscan::reporting::escape::field;
use imvscan::reporting::operator;
use imvscan::reporting::other::{self, OtherFindings};

use crate::output::{errln, outln};
use crate::{config_error, print_json, tryc};

#[derive(Subcommand)]
pub enum ReportCmd {
    /// Most recent scan report (summary).
    Latest {
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Recorded scans, newest first.
    List {
        /// Maximum number of scans to list.
        #[arg(long, value_name = "N", default_value_t = 20)]
        limit: usize,
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Full canonical report of one scan (JSON).
    Show {
        /// Scan id (see `report list`).
        scan_id: String,
    },
    /// Detections of a scan (default: latest).
    ///
    /// For a scan that was killed or failed, give its id: this lists the findings that it had saved while it ran.
    Detections {
        /// Scan id (default: the latest completed scan).
        scan_id: Option<String>,
        /// Show at most N files (0: all). The number left out is stated; JSON always has all.
        #[arg(long, value_name = "N", default_value_t = operator::FILES_TEXT_MAX)]
        limit: usize,
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Changes since the previous scan of the same paths: new, still present and gone detections (default: latest).
    ///
    /// Compares the persisted report with that of the previous completed scan of the same roots
    /// and scan policy. Nothing is scanned. A file detected before counts as gone only if it, and
    /// every directory above it, was checked this time; otherwise it is listed as not verified.
    Compare {
        /// Scan id (default: the latest completed scan).
        scan_id: Option<String>,
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Report of a scan as one HTML page (default: latest).
    ///
    /// Example: sudo imvscan report html --output /root/imvscan-report.html
    ///
    /// The page names files of the server and what was found in them. Keep it private: do not write it into a directory
    /// that the web server publishes. With --output only the owner and the group can read the file; a redirection with >
    /// uses the default permissions of the shell, which often let every user read it.
    ///
    /// The page is static and self-contained: no script and no remote resource. It holds the paths
    /// and SHA-256 of the detected files, so keep it as private as the report itself.
    Html {
        /// Scan id (default: the latest completed scan).
        scan_id: Option<String>,
        /// Write the page to this file (atomically, mode 0640) instead of stdout.
        ///
        /// An existing file is replaced and gets no more permissions than it had. A symbolic link or a device is
        /// refused (exit code 3).
        #[arg(long, value_name = "FILE")]
        output: Option<std::path::PathBuf>,
    },
    /// Coverage of a scan: complete / partial / not scanned, with reasons (default: latest).
    Coverage {
        /// Scan id (default: the latest completed scan).
        scan_id: Option<String>,
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Performance of a scan: time, throughput, memory, cache (default: latest).
    Performance {
        /// Scan id (default: the latest completed scan).
        scan_id: Option<String>,
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Signature feeds of the active generation: providers, rules, exclusions.
    Feeds {
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Operational health: configuration, paths, database, last scans, generation, metrics freshness (exit 3 if a check fails).
    ///
    /// Bounded and read-only by default: the generation is checked from its manifest and the
    /// metadata of its sources (presence, type, recorded size, mtime), the database is opened
    /// read-only. Source digests and database integrity are NOT verified unless --full-verify
    /// is given; the output says which verification ran. Incomplete coverage of the latest
    /// completed scan warns only when a reason is new or its count grew against the previous
    /// scan of the same roots and scan policy.
    Health {
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
        /// Also re-hash every source of the active generation against its manifest (as
        /// `signatures verify`) and run the database quick_check. Cost grows with the size of
        /// the rule set and the database.
        #[arg(long)]
        full_verify: bool,
        /// Record the result, so that `status` and `report health` show when the last full check was and what it found.
        #[arg(long, requires = "full_verify")]
        record: bool,
    },
}

fn open_db(p: &Paths) -> Result<Db, String> {
    let f = p.db_file();
    // A directory that this user may not enter does not mean that no scan has run.
    if !f.try_exists().map_err(|e| format!("cannot read the state database {}: {e}", f.display()))? {
        return Err(format!("There is no scan yet. Next: {}", "imvscan scan DIRECTORY"));
    }
    Db::open_read(&f).map_err(|e| e.to_string())
}

/// Status to show for a job: a `running` record is `running` only while its process is
/// proven alive; `stale` when proven gone; `running_unverified` when neither can be proven.
fn shown_status(row: &ScanRow) -> &str {
    if row.status != "running" {
        return &row.status;
    }
    match job_liveness(row) {
        JobLiveness::Running => "running",
        JobLiveness::Stale(_) => "stale",
        JobLiveness::Unknown(_) => "running_unverified",
    }
}

fn row_for(db: &Db, id: Option<&str>) -> Result<ScanRow, String> {
    match id {
        Some(i) => db.scan(i).map_err(|e| e.to_string())?.ok_or_else(|| format!("unknown scan id '{i}'")),
        None => db
            .last_scan(true)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("There is no completed scan yet. Next: {}", "imvscan scan DIRECTORY")),
    }
}

/// What scans that ended early found, for a reader who sees the latest completed scan. Empty if there is nothing to say.
fn early_alerts(db: &Db) -> Vec<Vec<String>> {
    match db.uncovered_findings() {
        Ok(found) => found.iter().map(Uncovered::lines).collect(),
        // No alert and an alert that cannot be read are not the same.
        Err(e) => vec![vec![format!("it is not known whether a scan that ended early found something: {e}"), "See: imvscan doctor".into()]],
    }
}

/// Lines that belong together, below each other.
fn block(label: &str, lines: &[String]) -> String {
    let gap = format!("\n{}", " ".repeat(label.chars().count()));
    label.to_string() + &lines.iter().map(|l| field(l).to_string()).collect::<Vec<_>>().join(&gap)
}

/// Largest persisted report read back into memory.
const REPORT_READ_MAX: u64 = 2 << 30;

fn load_report(p: &Paths, row: &ScanRow) -> Result<Value, String> {
    let rp = row.report_path.as_deref().ok_or_else(|| format!("scan {} has no persisted report (status {})", row.id, row.status))?;
    let path = std::path::Path::new(rp);
    // Persisted reports are only ever read from this mode's reports directory.
    if path.parent() != Some(p.reports.as_path()) {
        return Err(format!("report path {rp} is outside {}", p.reports.display()));
    }
    let v: Value = serde_json::from_slice(
        &imvscan::platform::read_regular(path, true, REPORT_READ_MAX).map_err(|e| format!("{rp}: {e} (removed by retention?)"))?,
    )
    .map_err(|e| format!("{rp}: {e}"))?;
    if v["scan_id"] != row.id.as_str() {
        return Err(format!("{rp}: report does not belong to scan {}", row.id));
    }
    Ok(v)
}

/// The findings that a scan without a report saved while it ran, in the form of a report, with one line that says
/// what they are. None if it saved nothing.
fn saved_report(db: &Db, row: &ScanRow) -> Result<Option<(Value, String)>, String> {
    let s = db.saved_findings(&row.id).map_err(|e| e.to_string())?;
    if s.files.is_empty() && s.damaged == 0 {
        return Ok(None);
    }
    let mut v = json!({ "scan_id": row.id, "files": s.files });
    let (detected, suspicious) = (operator::detected(&v).count(), operator::suspicious(&v).count());
    let mut providers = std::collections::BTreeMap::<String, u64>::new();
    for f in operator::detected(&v).flat_map(|f| f["findings"].as_array().into_iter().flatten()) {
        *providers.entry(f["provider"].as_str().unwrap_or("unknown").to_string()).or_default() += 1;
    }
    v["result"] = json!(match (detected, suspicious) {
        (0, 0) => "INCOMPLETE",
        (0, _) => "SUSPICIOUS",
        _ => "DETECTED",
    });
    v["counts"] = json!({ "files_detected": detected, "files_suspicious": suspicious, "detections_by_provider": providers });
    v["saved_findings"] = json!({ "scan_status": shown_status(row), "damaged": s.damaged });
    let mut note = format!(
        "Scan {} has no report (status: {}), and not every file was checked. This is what it had saved while it ran; \
         files that have only other findings are not saved.",
        row.id,
        shown_status(row)
    );
    if s.damaged > 0 {
        note += &format!(" {} saved result(s) are damaged and not shown.", s.damaged);
    }
    Ok(Some((v, note)))
}

/// What a scan record alone can say about it.
const MISSING_ANALYSIS: &str = "the duplicate analysis is incomplete or rules of a provider were not used";

/// Verdict wording. The file coverage is a separate dimension and is always named with it:
/// incomplete coverage never looks like a finished check, and a detection never hides it. No verdict
/// says that a system is clean: "no match" is all that a scan can tell. `missing`: the part of the
/// analysis that is missing although every file was read, if the caller knows it.
/// `other`: files with other findings; None: not known (an older record), so the text does not say that no
/// rule matched at all.
fn verdict(
    result: &str,
    coverage: &str,
    incomplete: Option<u64>,
    suspicious: Option<u64>,
    other: Option<u64>,
    missing: Option<&str>,
) -> String {
    let other_files = OtherFindings { files: other.unwrap_or(0), ..Default::default() }.files_text();
    let none = match other {
        None => "no malware rule matched".to_string(),
        Some(0) => "no rule matched".to_string(),
        Some(_) => format!("no malware match, {other_files}, please review"),
    };
    let files = match (coverage, incomplete) {
        (FILE_COVERAGE_COMPLETE, _) => "no file incomplete".to_string(),
        (FILE_COVERAGE_PARTIAL, Some(n)) if n > 0 => format!("coverage PARTIAL: {n} file(s) incomplete"),
        (FILE_COVERAGE_PARTIAL, _) => "coverage PARTIAL: interrupted before every file was reached".to_string(),
        _ => "coverage UNKNOWN: not recorded".to_string(),
    };
    let text = match result {
        "DETECTED" => {
            let mut more = suspicious.filter(|n| *n > 0).map(|n| format!("; {n} more file(s) suspicious")).unwrap_or_default();
            if other.is_some_and(|n| n > 0) {
                more += &format!("; {other_files}");
            }
            format!("DETECTED — at least one rule matched; {files}{more}")
        }
        "SUSPICIOUS" => format!("SUSPICIOUS — {none}; the PHP analysis found code to review; {files}"),
        "TEST_FILE" => {
            format!("{TEST_FILE_LABEL} — the harmless test file was found, {}; {files}", other::beside_a_test_file(other))
        }
        // With every file scanned, a part of the analysis is missing; the report says which.
        "INCOMPLETE" if coverage == FILE_COVERAGE_COMPLETE => {
            format!("INCOMPLETE — {none}; every file was scanned, but {}", missing.unwrap_or(MISSING_ANALYSIS))
        }
        "INCOMPLETE" if other.is_some_and(|n| n > 0) => {
            format!("INCOMPLETE — {none}; some files were not fully scanned; this does not mean that the files are harmless")
        }
        "INCOMPLETE" => "INCOMPLETE — some files were not fully scanned; this does not mean that the files are harmless".to_string(),
        "COMPLETE_NO_MATCH" if coverage == FILE_COVERAGE_COMPLETE => format!("NO MATCH — {none}, {files}"),
        "COMPLETE_NO_MATCH" => format!("NO MATCH, NOT PROVEN COMPLETE — {none}; {files}"),
        _ => return "UNKNOWN".to_string(),
    };
    let text = if suspicious.is_none() { text + "; suspicious files not known (no PHP analysis)" } else { text };
    if other.is_none() { text + "; other findings not known (older record)" } else { text }
}

/// The missing part of the analysis of a completed scan, from its report if there still is one.
fn missing_analysis(p: &Paths, row: &ScanRow) -> String {
    /// Only what is needed: `status` must stay small.
    #[derive(Default, serde::Deserialize)]
    #[serde(default)]
    struct Part {
        complete: Option<bool>,
        not_used: Vec<Value>,
    }
    #[derive(serde::Deserialize)]
    struct Parts {
        scan_id: String,
        signatures: Part,
        baseline_integrity: Option<Part>,
        duplicates: Option<Part>,
    }
    let read = || {
        let path = Path::new(row.report_path.as_deref()?);
        let inside = path.parent() == Some(p.reports.as_path());
        let bytes = inside.then(|| imvscan::platform::read_regular(path, true, imvscan::state::early::READ_MAX).ok())??;
        let r = serde_json::from_slice::<Parts>(&bytes).ok().filter(|r| r.scan_id == row.id)?;
        let complete = |x: Option<Part>| json!({ "complete": x.and_then(|x| x.complete) });
        Some(json!({
            "signatures": { "not_used": r.signatures.not_used },
            "baseline_integrity": complete(r.baseline_integrity),
            "duplicates": complete(r.duplicates),
        }))
    };
    read().map_or(MISSING_ANALYSIS.to_string(), |v| operator::missing_analysis(&v))
}

fn row_verdict(p: &Paths, r: &ScanRow) -> String {
    // The report says which part is missing; without one, both causes are named.
    let missing = (r.result.as_deref() == Some("INCOMPLETE") && r.files_incomplete == Some(0)).then(|| missing_analysis(p, r));
    let n = |v: Option<i64>| v.map(i64::unsigned_abs);
    verdict(
        r.result.as_deref().unwrap_or(""),
        r.file_coverage(),
        n(r.files_incomplete),
        n(r.files_suspicious),
        n(r.files_other_findings),
        missing.as_deref(),
    )
}

/// File coverage of a persisted report, whatever its result is.
fn report_coverage(v: &Value) -> &'static str {
    let interrupted = v["complete"] == false || v["interrupted"].is_object();
    match v["counts"]["files_incomplete"].as_u64() {
        Some(n) => file_coverage(n, interrupted),
        None => FILE_COVERAGE_UNKNOWN,
    }
}

/// Verdict of a persisted report with its file coverage and the received rules not executed.
fn report_verdict(v: &Value) -> String {
    let c = &v["counts"];
    let (incomplete, suspicious) = (c["files_incomplete"].as_u64(), c["files_suspicious"].as_u64());
    let missing = operator::missing_analysis(v);
    // An older report counts every match as a detection.
    let other = OtherFindings::from_report(v).map_or(0, |o| o.files);
    let mut s = verdict(v["result"].as_str().unwrap_or(""), report_coverage(v), incomplete, suspicious, Some(other), Some(&missing));
    let n = |k: &str| v["rule_coverage"][k].as_u64();
    if let (Some(all), Some(active), Some(suppressed)) = (n("rules_received"), n("rules_active"), n("rules_suppressed")) {
        let not = all.saturating_sub(active + suppressed);
        if not > 0 {
            s += &format!("; {not} of {all} received rules NOT executed");
        }
    } else {
        s += "; rule coverage not recorded";
    }
    s
}

/// The comparison of the report `v` of scan `row` with the previous comparable scan.
fn comparison(p: &Paths, db: &Db, row: &ScanRow, v: &Value) -> Result<Comparison, String> {
    let Some(prev) = db.previous_comparable_scan(row).map_err(|e| e.to_string())? else {
        return Ok(Comparison { baseline: compare::NO_BASELINE, previous_scan_id: None, previous_completed_at: None, changes: None });
    };
    // The record can outlive its report (removed by hand, or damaged): say so, compare nothing.
    let changes = load_report(p, &prev).ok().map(|b| compare::changes(v, &b));
    Ok(Comparison {
        baseline: if changes.is_some() { compare::PREVIOUS_SCAN } else { compare::PREVIOUS_REPORT_UNAVAILABLE },
        previous_scan_id: Some(prev.id),
        previous_completed_at: prev.completed_at,
        changes,
    })
}

fn summary(v: &Value) -> Value {
    json!({
        "scan_id": v["scan_id"], "started_at": v["started_at"], "completed_at": v["completed_at"],
        "generation": v["options"]["generation"], "roots": v["roots"],
        "result": v["result"], "verdict": report_verdict(v), "file_coverage": report_coverage(v), "exit_code": v["exit_code"],
        "counts": v["counts"],
        "overview": operator::overview(&operator::Facts::from_report(v)), "detection_groups": operator::groups_of_report(v),
    })
}

/// The reasons of a file entry as words: `size limit, php analysis incomplete: input`.
fn reasons_text(v: &Value) -> String {
    let one = |r: &Value| match r {
        Value::String(s) => s.replace('_', " "),
        Value::Object(m) => {
            m.iter().map(|(k, v)| format!("{}: {}", k.replace('_', " "), v.as_str().unwrap_or("see the JSON report"))).collect()
        }
        _ => String::new(),
    };
    v.as_array().into_iter().flatten().map(one).collect::<Vec<_>>().join(", ")
}

/// Human marker for a path that was not valid UTF-8 (shown lossy; `\u{fffd}` marks the bytes).
fn lossy_note(f: &Value) -> &'static str {
    if f["path_lossy"] == true { "  (path not valid UTF-8; \\u{fffd} marks undecodable bytes)" } else { "" }
}

fn print_summary(s: &Value) {
    outln!(
        "Scan       : {}  ({} → {})",
        field(s["scan_id"].as_str().unwrap_or("")),
        field(s["started_at"].as_str().unwrap_or("")),
        field(s["completed_at"].as_str().unwrap_or(""))
    );
    outln!("Generation : {}", field(s["generation"].as_str().unwrap_or("-")));
    outln!(
        "Roots      : {}",
        s["roots"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).map(|r| field(r).to_string()).collect::<Vec<_>>().join(", "))
            .unwrap_or_default()
    );
    let c = &s["counts"];
    outln!(
        "Files      : discovered {}  scanned {}  incomplete {}  error {}  detected {}  suspicious {}  test files {}  cache reused {}",
        c["files_discovered"],
        c["files_scanned"],
        c["files_incomplete"],
        c["files_error"],
        c["files_detected"],
        c["files_suspicious"].as_u64().map_or("unknown".to_string(), |n| n.to_string()),
        c["files_test"].as_u64().map_or("not recorded".to_string(), |n| n.to_string()),
        c["files_cache_hit"]
    );
    outln!("Result     : {}  (exit {})", s["verdict"].as_str().unwrap_or(""), s["exit_code"]);
}

pub fn run(p: &Paths, cmd: &ReportCmd) -> i32 {
    match cmd {
        ReportCmd::Feeds { json } => return feeds(p, *json),
        ReportCmd::Health { json, full_verify: false, .. } => return health(p, *json, Depth::Bounded, false),
        ReportCmd::Health { json, full_verify: true, record } => {
            let cfg = imvscan::config::Loaded::load(p, &Default::default()).map(|l| l.config).unwrap_or_default();
            return crate::governed(p, &cfg, imvscan::governor::JobKind::FullVerify, &p.signatures, |gate| {
                health(p, *json, Depth::Full(gate), *record)
            });
        }
        _ => {}
    }
    let db = tryc!(open_db(p));
    // Without an id these show the latest completed scan. It must not hide what a scan that ended early found.
    let early = match cmd {
        ReportCmd::List { .. } | ReportCmd::Show { .. } | ReportCmd::Feeds { .. } | ReportCmd::Health { .. } => Vec::new(),
        ReportCmd::Latest { .. } => early_alerts(&db),
        ReportCmd::Detections { scan_id, .. }
        | ReportCmd::Compare { scan_id, .. }
        | ReportCmd::Html { scan_id, .. }
        | ReportCmd::Coverage { scan_id, .. }
        | ReportCmd::Performance { scan_id, .. } => {
            if scan_id.is_none() {
                early_alerts(&db)
            } else {
                Vec::new()
            }
        }
    };
    let text = matches!(
        cmd,
        ReportCmd::Latest { json: false }
            | ReportCmd::Detections { json: false, .. }
            | ReportCmd::Compare { json: false, .. }
            | ReportCmd::Coverage { json: false, .. }
            | ReportCmd::Performance { json: false, .. }
    );
    for a in &early {
        if text {
            outln!("{}", block("ALERT: ", a));
        } else {
            for (i, l) in a.iter().enumerate() {
                errln!("{}{l}", if i == 0 { "imvscan: ALERT: " } else { "                " });
            }
        }
    }
    if text && !early.is_empty() {
        outln!("\nThe latest completed scan:\n");
    }
    match cmd {
        ReportCmd::List { limit, json } => {
            let rows = tryc!(db.scans_since(0).map_err(|e| e.to_string()));
            let rows: Vec<&ScanRow> = rows.iter().take(*limit).collect();
            if *json {
                print_json(&json!({ "scans": rows }));
            } else {
                if rows.is_empty() {
                    outln!("There is no scan yet. Next: {}", "imvscan scan DIRECTORY");
                    return 0;
                }
                outln!("{:<26} {:<16} {:<18} {:>7} {:>8}", "SCAN", "STARTED (UTC)", "RESULT", "FILES", "REVIEW");
                for r in rows {
                    let word = imvscan::reporting::result_word(r.result.as_deref().unwrap_or("-"));
                    let result = match shown_status(r) {
                        "complete" => word.to_string(),
                        // Not every file was reached, whatever it found.
                        "interrupted" => format!("{word}, stopped"),
                        "running_unverified" => "running?".into(),
                        other => other.to_string(),
                    };
                    // Not known is no 0.
                    let review = match (r.files_detected, r.files_suspicious) {
                        (Some(d), s) => (d + s.unwrap_or(0)).to_string(),
                        _ => "-".into(),
                    };
                    outln!(
                        "{:<26} {:<16} {:<18} {:>7} {review:>8}",
                        field(&r.id),
                        field(&r.started_at.get(..16).unwrap_or(&r.started_at).replace('T', " ")),
                        field(&result),
                        r.files_discovered.map(|v| v.to_string()).unwrap_or("-".into()),
                    );
                }
                outln!("\nREVIEW: detected and suspicious files. Show them: {}", "imvscan report detections SCAN");
            }
            0
        }
        ReportCmd::Show { scan_id } => {
            let row = tryc!(row_for(&db, Some(scan_id)));
            print_json(&tryc!(load_report(p, &row)));
            0
        }
        ReportCmd::Latest { json } => {
            // The latest *job* may be interrupted: say so instead of showing an older result as current.
            match db.last_scan(false) {
                Ok(Some(any)) if any.status != "complete" => {
                    errln!(
                        "imvscan: notice: the most recent scan job {} is {}; showing the latest completed scan",
                        any.id,
                        shown_status(&any)
                    );
                }
                Ok(_) => {}
                Err(e) => errln!("imvscan: notice: it is not known whether a later scan failed: {e}. See: imvscan doctor"),
            }
            let row = tryc!(row_for(&db, None));
            let v = tryc!(load_report(p, &row));
            let mut s = summary(&v);
            let compared = tryc!(comparison(p, &db, &row, &v));
            s["comparison"] = json!(compared);
            if *json {
                print_json(&s)
            } else {
                let o = operator::overview(&operator::Facts::from_report(&v));
                let line = compared.line();
                let add = operator::Added { compared: Some(&line), saved: None };
                outln!("DETAILS");
                print_summary(&s);
                let groups = operator::groups_text(&operator::groups_of_report(&v));
                outln!("\n{groups}{}", operator::summary_text(&operator::Head::from_report(&v), &o, &add).trim_end());
            }
            0
        }
        ReportCmd::Detections { scan_id, limit, json } => {
            let row = tryc!(row_for(&db, scan_id.as_deref()));
            let saved = if row.report_path.is_none() { tryc!(saved_report(&db, &row)) } else { None };
            let (v, note) = match saved {
                Some((v, note)) => (v, Some(note)),
                None => (tryc!(load_report(p, &row)), None),
            };
            let (coverage, said) = match note {
                None => (report_coverage(&v), report_verdict(&v)),
                Some(_) => {
                    let result = v["result"].as_str().unwrap_or("");
                    (
                        FILE_COVERAGE_PARTIAL,
                        verdict(result, FILE_COVERAGE_PARTIAL, None, v["counts"]["files_suspicious"].as_u64(), None, None),
                    )
                }
            };
            let entry = |f: &Value| {
                let list = |k: &str| f[k].as_array().cloned().unwrap_or_default();
                json!({ "path": f["path"], "sha256": f["sha256"], "size": f["size"], "owner": f["owner"], "modified_at": f["modified_at"],
                        "coverage": f["coverage"], "findings": list("findings"), "other_findings": list("other_findings"),
                        "suspicious": list("suspicious") })
            };
            let det: Vec<Value> = operator::detected(&v).map(entry).collect();
            let sus: Vec<Value> = operator::suspicious(&v).map(entry).collect();
            let other: Vec<Value> = imvscan::reporting::other::entries(&v).map(entry).collect();
            let mut out = json!({ "scan_id": v["scan_id"], "result": v["result"], "verdict": said, "file_coverage": coverage,
                              "files_other_findings": v["counts"]["other_findings"]["files"], "other_files": other,
                              "files_detected": v["counts"]["files_detected"], "files_suspicious": v["counts"]["files_suspicious"], "detections_by_provider": v["counts"]["detections_by_provider"],
                              "detection_groups": operator::groups_of_report(&v), "files": det, "suspicious_files": sus, "files_test": v["counts"]["files_test"],
                              "test_files": operator::test_files(&v).map(|f| json!({ "path": f["path"], "test_file": f["test_file"] })).collect::<Vec<_>>() });
            if note.is_some() {
                out["saved_findings"] = v["saved_findings"].clone();
            }
            if *json {
                print_json(&out);
            } else {
                if let Some(n) = note {
                    outln!("{n}\n");
                }
                // The report's own file entries (they carry path_lossy for the human marker).
                let mut text = operator::groups_text(&operator::groups_of_report(&v));
                let rest = "use --limit 0 to show all, or --json";
                text += &operator::files_text(operator::detected(&v), "detected", det.len() as u64, *limit, rest);
                if !sus.is_empty() {
                    if !det.is_empty() {
                        text.push('\n');
                    }
                    text += &operator::files_text(operator::suspicious(&v), "suspicious", sus.len() as u64, *limit, rest);
                }
                if !other.is_empty() {
                    if !det.is_empty() || !sus.is_empty() {
                        text.push('\n');
                    }
                    text += &operator::other_text(imvscan::reporting::other::entries(&v), other.len() as u64, *limit, rest);
                }
                let tests = operator::test_files_text(operator::test_files(&v), v["counts"]["files_test"].as_u64().unwrap_or(0));
                if !text.is_empty() && !tests.is_empty() && !text.ends_with("\n\n") {
                    text.push('\n');
                }
                text += tests.trim_start_matches('\n');
                let gap = if text.is_empty() { "" } else { "\n" };
                crate::output::text(&text);
                let files = |n: u64| if n == 1 { "1 file".to_string() } else { format!("{n} files") };
                let suspicious = v["counts"]["files_suspicious"].as_u64().map_or("not known".to_string(), files);
                outln!("{gap}Detected   : {}", files(det.len() as u64));
                outln!("Suspicious : {suspicious}");
                outln!("Result     : {}", out["verdict"].as_str().unwrap_or(""));
            }
            0
        }
        ReportCmd::Compare { scan_id, json } => {
            let row = tryc!(row_for(&db, scan_id.as_deref()));
            let v = tryc!(load_report(p, &row));
            let compared = tryc!(comparison(p, &db, &row, &v));
            if *json {
                print_json(&json!({ "scan_id": v["scan_id"], "result": v["result"], "verdict": report_verdict(&v),
                                    "file_coverage": report_coverage(&v), "comparison": compared }));
            } else {
                outln!("Scan       : {}  ({})", field(&row.id), field(row.completed_at.as_deref().unwrap_or("not completed")));
                crate::output::text(&compared.text());
                outln!("Result     : {}", report_verdict(&v));
            }
            0
        }
        ReportCmd::Html { scan_id, output } => {
            if let Some(o) = output {
                tryc!(crate::check_report_file(o));
            }
            let row = tryc!(row_for(&db, scan_id.as_deref()));
            let v = tryc!(load_report(p, &row));
            let page = imvscan::reporting::html::page(&v, &tryc!(comparison(p, &db, &row, &v)), &early);
            match output {
                Some(o) => {
                    if let Err(e) = crate::write_report_file(o, &page) {
                        return crate::operational_failure(e);
                    }
                    let word = imvscan::reporting::result_word(v["result"].as_str().unwrap_or("unknown"));
                    crate::output::told(&format!("Report written to {} (result of the scan: {word})", o.display()));
                }
                None => crate::output::raw(&page),
            }
            0
        }
        ReportCmd::Coverage { scan_id, json } => {
            let row = tryc!(row_for(&db, scan_id.as_deref()));
            let v = tryc!(load_report(p, &row));
            let c = &v["counts"];
            let inc: Vec<Value> = v["files"]
                .as_array()
                .map(|a| a.iter().filter(|f| f["coverage"] != "COMPLETE").map(|f| json!({ "path": f["path"], "coverage": f["coverage"], "disposition": f["disposition"], "reasons": f["reasons"] })).collect())
                .unwrap_or_default();
            let out = json!({
                "scan_id": v["scan_id"], "result": v["result"], "verdict": report_verdict(&v), "file_coverage": report_coverage(&v),
                "complete": report_coverage(&v) == FILE_COVERAGE_COMPLETE,
                "files_discovered": c["files_discovered"], "files_incomplete": c["files_incomplete"], "files_error": c["files_error"],
                "files_skipped": c["files_skipped"], "by_coverage": c["by_coverage"], "by_reason": c["by_reason"],
                "rules": {
                    "reconciled": v["rules"]["reconciled"],
                    "hash_rules": v["rules"]["hash_rules"], "pattern_rules": v["rules"]["pattern_rules"], "yara_rules": v["rules"]["yara_rules"],
                    "unsupported": v["rules"]["unsupported"], "invalid": v["rules"]["invalid"], "suppressed": v["rules"]["suppressed"],
                },
                "files": inc,
            });
            if *json {
                print_json(&out);
            } else {
                let h = operator::Head::from_report(&v);
                outln!("Files      : {}", h.files_text());
                for n in operator::overview(&operator::Facts::from_report(&v)).not_checked.iter().filter(|n| n.kind == "incomplete") {
                    outln!("Not checked: {}", field(&n.text));
                }
                for f in v["files"].as_array().into_iter().flatten().filter(|f| f["coverage"] != "COMPLETE") {
                    outln!("  {}  ({}){}", field(f["path"].as_str().unwrap_or("")), field(&reasons_text(&f["reasons"])), lossy_note(f));
                }
                outln!("Result     : {}", out["verdict"].as_str().unwrap_or(""));
            }
            0
        }
        ReportCmd::Performance { scan_id, json } => {
            let row = tryc!(row_for(&db, scan_id.as_deref()));
            let v = tryc!(load_report(p, &row));
            let m = &v["metrics"];
            let out = json!({
                "scan_id": v["scan_id"], "workers": v["options"]["workers"], "incremental": v["options"]["incremental"],
                "files_discovered": v["counts"]["files_discovered"], "files_cache_hit": v["counts"]["files_cache_hit"],
                "files_hash_reevaluated": v["counts"]["files_hash_reevaluated"], "metrics": m,
                "rules": { "unique_body_signatures": v["rules"]["unique_body_signatures"], "unique_anchors": v["rules"]["unique_anchors"], "unique_hashes": v["rules"]["unique_hashes"], "load": v["rules"]["load"] },
            });
            if *json {
                print_json(&out);
            } else {
                outln!(
                    "Time       : load {} ms  scan {} ms  wall {} ms  cpu {} ms",
                    m["load_ms"],
                    m["scan_ms"],
                    m["wall_ms"],
                    m["cpu_time_ms"]
                );
                outln!("Memory     : peak RSS {:.1} MiB", m["peak_rss_bytes"].as_f64().unwrap_or(0.0) / 1048576.0);
                outln!("Bytes      : corpus {}  read {}", m["corpus_bytes"], m["bytes_read"]);
                let f = |k: &str| m[k].as_f64().unwrap_or(0.0);
                outln!(
                    "Throughput : effective {:.1} MiB/s  read {:.1} MiB/s  {:.0} files/s",
                    f("effective_mib_per_sec"),
                    f("read_mib_per_sec"),
                    f("files_scanned_per_sec")
                );
                outln!(
                    "Cache      : reused {}  hash re-evaluated {}  of {} files",
                    out["files_cache_hit"],
                    out["files_hash_reevaluated"],
                    out["files_discovered"]
                );
            }
            0
        }
        ReportCmd::Feeds { .. } | ReportCmd::Health { .. } => unreachable!(),
    }
}

/// Counts of a generation that another program version compiled are not those of a scan.
fn other_version(m: &generation::GenManifest) -> Option<String> {
    (!m.by_this_program()).then(|| {
        format!(
            "counted by version {}, which compiled this generation; this program is version {} and may execute other rules: \
             `imvscan signatures compile` counts them again",
            m.engine_version,
            env!("CARGO_PKG_VERSION")
        )
    })
}

fn feeds(p: &Paths, json_out: bool) -> i32 {
    let cur = tryc!(generation::current(p));
    let Some(id) = cur else {
        return config_error(generation::NONE_ACTIVE);
    };
    let m = tryc!(generation::read_manifest(p, &id));
    let now = Evaluator::new(p);
    let e = now.check(&m);
    let out = json!({
        "generation": id, "created_at": m.created_at, "engine_version": m.engine_version,
        "program_version": env!("CARGO_PKG_VERSION"), "compiled_by_this_version": m.by_this_program(),
        "by_provider": m.coverage.get("by_provider"), "exclusions": m.coverage.get("exclusions"),
        "excluded_providers": m.excluded_providers, "global_exclusion_providers": m.global_exclusion_providers,
        "sources": m.sources.iter().map(|s| json!({ "provider": s.provider, "format": s.format, "path": s.path, "size": s.size, "sha256": s.sha256 })).collect::<Vec<_>>(),
        "load_peak_rss_bytes": m.load_peak_rss_bytes,
        "registry": now.report(Some(&m)), "not_used": e.not_used, "warnings": e.warnings,
    });
    if json_out {
        print_json(&out);
    } else {
        outln!("Generation : {}  created {}  compiled by version {}", field(&id), field(&m.created_at), field(&m.engine_version));
        if let Some(n) = other_version(&m) {
            outln!("Note       : {}", field(&n));
        }
        if let Some(bp) = m.coverage.get("by_provider").and_then(|v| v.as_object()) {
            for (prov, g) in bp {
                outln!(
                    "  {:<16} active {:>9}  suppressed {:>6}  unsupported {:>7}  invalid {:>5}",
                    field(prov),
                    g["rules_active"],
                    g["rules_suppressed"],
                    g["rules_unsupported"],
                    g["rules_invalid"]
                );
            }
        }
        for e in &m.excluded_providers {
            outln!("  excluded: {} ({})", field(&e.provider), field(&e.reasons.join("; ")));
        }
        for n in &e.not_used {
            outln!("  NOT USED: {}", field(&n.text()));
        }
        if !e.not_used.is_empty() {
            outln!("  Next: {}", field(&e.next_step(p)));
        }
        for w in &e.warnings {
            outln!("  warning: {}: {}", field(&w.provider), field(&w.text));
        }
        for x in e.states.iter().filter(|x| x.worth_a_line()) {
            outln!(
                "  states : {}: {}data {}, rules {}",
                field(&x.provider),
                x.licence.as_ref().map(|l| format!("licence {}, ", l.state)).unwrap_or_default(),
                x.database.state,
                x.availability.state
            );
        }
    }
    0
}

/// One health check: ok / warn / fail with detail.
pub(crate) fn check(name: &str, level: &str, detail: impl Into<String>) -> Value {
    json!({ "check": name, "level": level, "category": "operational", "detail": crate::plain(&detail.into()) })
}

/// A check that could not be decided: not looked at, or what was found does not tell. `level` says how much attention it needs; it is
/// never `ok`. The answer names it in `completeness`.
fn undecided(name: &str, level: &str, reason: impl Into<String>) -> Value {
    let mut c = check(name, level, reason);
    c[UNDECIDED] = json!(true);
    c
}

/// Whether every check could be decided, apart from what the checks found: a failure and an undecided check stand side by side (ENG-03).
fn completeness(checks: &[Value]) -> Value {
    let open: Vec<Value> =
        checks.iter().filter(|c| c[UNDECIDED] == true).map(|c| json!({ "check": c["check"], "reason": c["detail"] })).collect();
    json!({ "complete": open.is_empty(), "undecided": open })
}

fn print_completeness(v: &Value) {
    let names: BTreeSet<&str> = v["undecided"].as_array().into_iter().flatten().filter_map(|c| c["check"].as_str()).collect();
    if !names.is_empty() {
        outln!("Not decided: {} (the lines above say why)", names.into_iter().collect::<Vec<_>>().join(", "));
    }
}

/// A security finding (level `alert`): reported next to, never folded into, operational health.
/// `lines`: the same for people, one text for each line. Only [`print_checks`] reads them; [`for_programs`] leaves them out.
fn security_check(name: &str, detail: String, lines: Vec<String>) -> Value {
    json!({ "check": name, "level": "alert", "category": "security", "detail": detail, LINES: lines })
}

const LINES: &str = "lines";
/// Marks a check of [`undecided`]. For [`completeness`] only.
const UNDECIDED: &str = "undecided";

/// The checks for programs.
fn for_programs(checks: &[Value]) -> Vec<Value> {
    let mut checks = checks.to_vec();
    checks.iter_mut().filter_map(Value::as_object_mut).for_each(|c| [LINES, UNDECIDED].iter().for_each(|k| drop(c.remove(*k))));
    checks
}

/// Health of one `running` record: OK only when its process is proven alive.
fn running_check(name: &str, row: &ScanRow) -> Value {
    match job_liveness(row) {
        JobLiveness::Running => check(name, "ok", format!("scan {} is running (process {} verified)", row.id, row.pid)),
        JobLiveness::Stale(why) => check(
            name,
            "warn",
            format!(
                "scan job {} is recorded as running but is STALE: {why}; it ended without a record (killed or crashed) \
                 and the next stateful scan records it as interrupted",
                row.id
            ),
        ),
        JobLiveness::Unknown(why) => {
            undecided(name, "warn", format!("scan job {} is recorded as running, but it cannot be verified: {why}", row.id))
        }
    }
}

/// How much `report health` verifies in one run.
#[derive(Clone, Copy)]
pub(crate) enum Depth<'a> {
    /// Default: bounded, metadata only. Its cost does not grow with the size of the rule
    /// set or of the state database: no generation source body is read and no database
    /// integrity scan runs.
    Bounded,
    /// `--full-verify`: additionally re-hashes every source of the active generation
    /// against its manifest (as `signatures verify`) and runs `PRAGMA quick_check`.
    Full(&'a imvscan::governor::heavy::Gate),
}

/// What this run verified, stated explicitly so that a bounded run is never read as a
/// passed full verification.
fn verification(p: &Paths, depth: Depth<'_>) -> Value {
    let last = last_verification(p);
    match depth {
        Depth::Bounded => json!({
            "mode": "bounded", "generation_digests_verified": false, "database_integrity_checked": false,
            "note": "quick checks only: the content of the rule files and of the scan history was NOT checked. \
                     Full check: imvscan report health --full-verify",
            "last_full": last,
        }),
        Depth::Full(_) => json!({
            "mode": "full", "generation_digests_verified": true, "database_integrity_checked": true,
            "note": "full check: the content of every active rule file was compared with its recorded checksum, and the scan history was \
                     checked (the lines above have the results)",
            "last_full": last,
        }),
    }
}

fn print_verification(v: &Value) {
    outln!("Checked    : {}", field(v["note"].as_str().unwrap_or("")));
    if !v["last_full"].is_null() {
        outln!("Full check : {}", field(&imvscan::state::verified::text(&v["last_full"])));
    }
}

/// The last full check that was recorded. History, not a result of this run.
fn last_verification(p: &Paths) -> Option<Value> {
    let db = Db::open_read(&p.db_file()).ok()?;
    let current = generation::current(p).ok().flatten();
    imvscan::state::verified::last(&db, current.as_deref(), imvscan::state::jobs::unix_now())
}

/// Write down what a full check found. If that does not work the check counts all the same, and this is said.
fn record_verification(p: &Paths, started_at: String, checks: &[Value]) {
    let full = |c: &&Value| matches!(c["check"].as_str(), Some("signature_generation" | "state_database"));
    let failed = checks.iter().filter(full).filter(|c| c["level"] != "ok").filter_map(|c| c["check"].as_str().map(String::from)).collect();
    let v = imvscan::state::verified::Verified {
        generation: generation::current(p).ok().flatten(),
        started_at,
        completed_at: imvscan::state::now(),
        failed,
        engine_version: env!("CARGO_PKG_VERSION").into(),
    };
    if let Err(e) = imvscan::state::verified::record(&p.db_file(), &v) {
        errln!("imvscan: notice: the result of this full check was not recorded: {e}");
    }
}

/// Application paths against the trust rules (read-only: nothing is created).
fn paths_trust_check(p: &Paths) -> Value {
    let policy = imvscan::platform::paths::TrustPolicy::for_process();
    match p.verify(&policy) {
        Ok(()) => check(
            "paths_trust",
            "ok",
            if policy.enforce {
                "application paths trusted (owner and mode rules enforced)"
            } else {
                "application paths trusted (no symlinks; owner and mode rules apply to root only)"
            },
        ),
        Err(e @ imvscan::platform::paths::PathError::Untrusted(_)) => check("paths_trust", "fail", e.to_string()),
        Err(e) => undecided("paths_trust", "fail", e.to_string()),
    }
}

fn generation_check(p: &Paths, depth: Depth<'_>) -> Value {
    // Damage is an answer. Everything else means that the rules could not be looked at to the end.
    let failed = |e: generation::GenError| {
        let of = if e.is_corrupt() { check } else { undecided };
        of("signature_generation", "fail", e.to_string())
    };
    let id = match generation::current(p) {
        Ok(Some(id)) => id,
        Ok(None) => return check("signature_generation", "fail", "no active signature generation"),
        Err(e) => return failed(e),
    };
    // A scan refuses a rule set without an executable rule.
    match generation::read_manifest(p, &id) {
        Ok(m) if m.rules_active() == 0 => {
            return check("signature_generation", "fail", format!("{id}: no executable rule; every scan is refused"));
        }
        _ => {}
    }
    if let Depth::Full(gate) = depth {
        return match generation::verify(p, &id, gate) {
            Ok((_, m)) => check("signature_generation", "ok", format!("{id} verified: {} source digest(s) re-hashed", m.sources.len())),
            Err(e) => failed(e),
        };
    }
    match generation::check_metadata(p, &id) {
        Ok(m) if m.warnings.is_empty() => check(
            "signature_generation",
            "info",
            format!(
                "{id}: {} files present with their recorded sizes (rule files and lists of exclusions); their content was not checked",
                m.sources
            ),
        ),
        Ok(m) => {
            check("signature_generation", "warn", format!("{id}: {}; run `imvscan report health --full-verify`", m.warnings.join("; ")))
        }
        Err(e) => failed(e),
    }
}

/// The set of the included rules in use, its signature, and signed sets that are not used.
fn included_rules_checks(p: &Paths) -> Vec<Value> {
    const NAME: &str = "included_rules";
    let r = generation::included::included_rules(p, &imvscan::state::now()[..10]);
    let mut out: Vec<Value> = r.warnings.iter().map(|w| check(NAME, "warn", w.as_str())).collect();
    if let Some(u) = &r.in_use {
        let signature = match (u.signature, &u.detail) {
            ("verified", _) => "signature verified in this run".to_string(),
            ("program_package", _) => "no signature of its own".to_string(),
            ("revoked", d) => format!("REVOKED: {}", d.as_deref().unwrap_or("not known")),
            (_, d) => format!("signature not checked: {}", d.as_deref().unwrap_or("not known")),
        };
        let level = match u.signature {
            "revoked" => "fail",
            "not_checked" => "info",
            _ => "ok",
        };
        out.push(check(NAME, level, format!("version {} from {}; {signature}", u.version, u.origin.text())));
    }
    out
}

/// `None`: no generation is active.
fn active_manifest(p: &Paths) -> Result<Option<generation::GenManifest>, generation::GenError> {
    generation::current(p)?.map(|id| generation::read_manifest(p, &id)).transpose()
}

/// Whether the rules of the active generation may be used now, and what else the terms and the
/// settings of the providers ask for.
fn provider_checks(p: &Paths) -> Vec<Value> {
    const NAME: &str = "provider_eligibility";
    let now = Evaluator::new(p);
    let (m, unread) = match active_manifest(p) {
        Ok(m) => (m, None),
        Err(e) => (None, Some(e)),
    };
    let e = now.check_active(m.as_ref());
    let mut out = Vec::new();
    if !e.not_used.is_empty() {
        let text = format!("rules that are installed or expected are not used: {}. Next: {}", e.reasons(), e.next_step(p));
        out.push(check(NAME, "fail", text));
    }
    let unusable: Vec<String> = now.unusable.defs.values().chain(now.unusable.admin.values()).cloned().collect();
    if !unusable.is_empty() {
        out.push(check("provider_settings", "fail", format!("{}; correct it, every compile and import is refused", unusable.join("; "))));
    }
    for w in &e.warnings {
        out.push(check(NAME, "warn", format!("{}: {}", w.provider, w.text)));
    }
    if let Some(e) = unread {
        out.push(undecided(NAME, "warn", format!("the providers of the active generation are not known: {e}")));
    } else if out.iter().all(|c| c["check"] != NAME) {
        out.push(check(NAME, "ok", "every provider of the active generation may be used now"));
    }
    for (provider, places) in now.to_delete() {
        out.push(check(
            "provider_data_deletion",
            "warn",
            format!(
                "the terms of {provider} demand the deletion of its data; iMVScan does not delete it. Run `imvscan signatures compile` \
                 if the active generation is among them, then delete: {}",
                places.join(", ")
            ),
        ));
    }
    out.extend(update_checks(p));
    if let Some(t) = now.clock.warning() {
        out.push(check("clock", "warn", format!("{t} for the end of an authorization; correct the clock")));
    }
    out
}

/// Providers whose updates fail, or did not succeed for some days. A state database that cannot be read has its
/// own check, so it is not repeated here.
fn update_checks(p: &Paths) -> Vec<Value> {
    use imvscan::feeds::{Registry, view};
    let unix = imvscan::state::jobs::unix_now();
    let v = view::status(p, &Registry::load_usable(p).0, None, &imvscan::state::now()[..10], unix);
    // Only if the database itself opens: else its own check says it.
    let db = Db::open_read(&p.db_file()).ok();
    let (v, unread) = match v {
        Ok(v) => (Some(v), None),
        Err(e) => (None, db.as_ref().map(|_| e.to_string())),
    };
    let waits = db.and_then(|db| imvscan::state::rules_wait::rule_set(p, &db).err());
    let bad = |x: &&Value| x["overdue"] == true || !x["error"].is_null();
    let text = |x: &Value| {
        if x["error"].is_null() && view::only_data_is_old(x) {
            let (id, n) = (x["id"].as_str().unwrap_or_default(), &x["data_age_days"]);
            let see = command("imvscan feeds status", id, "PROVIDER");
            return format!("the updates of {id} work, but the newest file of the provider is {n} days old. See: {see}");
        }
        let (id, days) = (x["id"].as_str().unwrap_or_default(), &x["days_since_success"]);
        let age = days.as_i64().map_or("it never succeeded".into(), |n| format!("the last success was {n} days ago"));
        let why = x["error"]["text"].as_str().map(|t| format!(" ({t})")).unwrap_or_default();
        let see = command("imvscan feeds status", id, "PROVIDER");
        let state = if x["download"] == "POSTPONED" { "was postponed" } else { "does not work" };
        format!("the update of {id} {state}: {age}{why}. See: {see}")
    };
    let l = v.as_ref().and_then(|v| v["providers"].as_array()).into_iter().flatten();
    let mut out: Vec<Value> = l.filter(bad).map(|x| check("provider_updates", "warn", text(x))).collect();
    out.extend(unread.map(|e| undecided("provider_updates", "warn", e)));
    if let Some((on, db)) = view::timer_since(p, UPDATE).zip(Db::open_read(&p.db_file()).ok()) {
        let daily = view::updated_daily(p, &Registry::load_usable(p).0, &imvscan::state::now()[..10]);
        let daily: Vec<&str> = daily.iter().map(|st| st.id.as_str()).collect();
        match view::never_updated(p, &daily, &db, on, unix) {
            Ok(v) if v.is_empty() => {}
            Ok(v) => {
                let text = format!(
                    "the daily update is switched on, but no update of {} is recorded: it may not start. See: systemctl status imvscan-update.timer \
                     imvscan-update.service",
                    v.join(", ")
                );
                out.push(check("provider_updates", "warn", text));
            }
            Err(e) => out.push(undecided("provider_updates", "warn", e.to_string())),
        }
    }
    out.extend(waits.map(|e| undecided("waiting_rule_updates", "warn", e.to_string())));
    for w in waiting_updates(p) {
        // Once is what a long scan does. Again: nobody may notice that the rules get old.
        let level = if w["times"].as_u64() >= Some(imvscan::state::rules_wait::WARN_FROM) { "warn" } else { "info" };
        out.push(check("waiting_rule_updates", level, w["text"].as_str().unwrap_or_default()));
    }
    out
}

fn waiting_updates(p: &Paths) -> Vec<Value> {
    use imvscan::feeds::{Registry, view};
    view::waiting(p, &Registry::load_usable(p).0, &imvscan::state::now()[..10], imvscan::state::jobs::unix_now())
}

/// Signature compile/activation lock, read passively from the kernel lock table.
fn lock_check(p: &Paths) -> Value {
    match generation::compile_lock_held(p) {
        Ok(true) => check("signature_lock", "ok", "a signature compile or activation is in progress (signatures.lock held)"),
        Ok(false) => check("signature_lock", "ok", "no signature compile or activation in progress"),
        Err(e) => undecided("signature_lock", "info", format!("lock state unknown: /proc/locks: {e}")),
    }
}

/// Health checks shared by `report health` and `doctor`, and the structured comparison of
/// incomplete reasons (`None` without a completed scan).
fn health_checks(p: &Paths, depth: Depth<'_>) -> (Vec<Value>, Option<Value>) {
    let mut out = vec![paths_trust_check(p)];
    let mut incomplete = None;
    let f = p.db_file();
    // Never create the database from a read-only command.
    let mig = imvscan::state::migrate::migration_state(&f);
    if let Err(e) = f.try_exists() {
        out.push(undecided("state_database", "fail", format!("cannot read {}: {e}", f.display())));
    } else if !f.exists() {
        out.push(undecided("state_database", "warn", "no state database yet (no stateful scan has run)"));
    } else if matches!(mig.state, "MIGRATION_PENDING" | "MIGRATION_FAILED") {
        // Read-only: never migrates. The scan records of the old schema are not read.
        // A pending migration is done by the next writing command (WARN). A failed one blocks
        // scanning until its cause is fixed, so health must not look healthy (FAIL).
        let level = if mig.state == "MIGRATION_FAILED" { "fail" } else { "warn" };
        out.push(undecided("state_database", level, format!("{}; database checks skipped until it is migrated", migration_summary(&mig))));
    } else {
        // An at-rest database is read without locks: if a writer changed it meanwhile, read again.
        for attempt in 1..=3 {
            let mut part = Vec::new();
            let (unchanged, inc) = match Db::open_read(&f) {
                Ok(mut db) => {
                    if let Depth::Full(gate) = depth
                        && let Err(e) = db.governed(gate)
                    {
                        part.push(undecided("state_database", "fail", e.to_string()));
                    }
                    let inc = db_checks(p, &db, depth, &mut part);
                    (db.unchanged(), inc)
                }
                Err(e) => {
                    part.push(undecided("state_database", "fail", e.to_string()));
                    (true, None)
                }
            };
            if unchanged || attempt == 3 {
                out.extend(part);
                incomplete = inc;
                break;
            }
        }
    }
    out.push(generation_check(p, depth));
    out.extend(included_rules_checks(p));
    out.extend(provider_checks(p));
    if let Some(n) =
        generation::current(p).ok().flatten().and_then(|id| generation::read_manifest(p, &id).ok()).and_then(|m| other_version(&m))
    {
        out.push(check("signature_generation_version", "info", n));
    }
    out.push(lock_check(p));
    let snap = p.metrics.join("snapshot.json");
    match std::fs::metadata(&snap).and_then(|m| m.modified()) {
        Ok(t) => {
            // A time after the present one is no age: it would look fresh until the clock gets there.
            out.push(match std::time::SystemTime::now().duration_since(t).map(|d| d.as_secs()) {
                Ok(age) => check("metrics_snapshot", if age > 2 * 86_400 { "warn" } else { "ok" }, format!("published {age} s ago")),
                Err(_) => undecided("metrics_snapshot", "warn", "age not known, the clock of this system is before the publication time"),
            });
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => out.push(check("metrics_snapshot", "warn", "no metrics snapshot published")),
        Err(e) => out.push(undecided("metrics_snapshot", "warn", format!("cannot read {}: {e}", snap.display()))),
    }
    (out, incomplete)
}

/// ` (a 1, b 2)` of the non-zero entries of a count map, else nothing (raw: check details are
/// escaped when printed).
fn nonzero(m: &BTreeMap<String, u64>) -> String {
    let v: Vec<String> = m.iter().filter(|(_, n)| **n > 0).map(|(k, n)| format!("{k} {n}")).collect();
    if v.is_empty() { String::new() } else { format!(" ({})", v.join(", ")) }
}

/// Containers not unpacked in the latest completed scan: a separate, counted category shown
/// for information; it never changes the health level. From the scan record (schema v4);
/// for an older record, from its persisted report.
fn not_unpacked_check(p: &Paths, row: &ScanRow) -> Option<Value> {
    let (n, by) = match &row.not_unpacked_by_format {
        Some(m) => (m.values().sum::<u64>(), nonzero(m)),
        None => {
            let v = load_report(p, row).ok()?;
            let d = v.get("detection_coverage")?;
            let m: BTreeMap<String, u64> = serde_json::from_value(d["containers_by_format"].clone()).unwrap_or_default();
            (d["containers_not_unpacked"].as_u64()?, nonzero(&m))
        }
    };
    Some(check(
        "containers_not_unpacked",
        "ok",
        format!("{}: {n} containers not unpacked{by}; outer bytes scanned, members not inspected", row.id),
    ))
}

/// Incomplete reasons of the latest completed scan compared with the previous comparable
/// scan (same roots as a set, same recorded scan policy; `Db::previous_comparable_scan`).
/// Warns only when a reason is new or its count grew; stable or lower counts of known reasons
/// are `ok`, because the same few large files are normal on a system. The exit code of the scans is unchanged by this.
fn incomplete_check(db: &Db, c: &ScanRow) -> (Value, Value) {
    let total = c.files_incomplete.unwrap_or(0);
    let Some(cur) = &c.incomplete_by_reason else {
        let detail = json!({ "scan_id": c.id, "files_incomplete": total, "by_reason": Value::Null, "baseline": "NO_BASELINE",
                             "previous_scan_id": Value::Null, "previous_by_reason": Value::Null, "increases": [] });
        return if total == 0 {
            (check("incomplete_reasons", "ok", format!("{}: no file incomplete", c.id)), detail)
        } else {
            (
                check(
                    "incomplete_reasons",
                    "info",
                    format!(
                        "{}: {total} files incomplete; NO_BASELINE: per-reason counts not recorded (scan completed before \
                         state schema v4), nothing to compare",
                        c.id
                    ),
                ),
                detail,
            )
        };
    };
    let prev = match db.previous_comparable_scan(c) {
        Ok(p) => p,
        Err(e) => return (undecided("incomplete_reasons", "fail", e.to_string()), Value::Null),
    };
    let prev_map = prev.as_ref().and_then(|p| p.incomplete_by_reason.clone());
    let ups = prev_map.as_ref().map(|pm| imvscan::reporting::incomplete_increases(cur, pm)).unwrap_or_default();
    let detail = json!({
        "scan_id": c.id, "files_incomplete": total, "by_reason": cur,
        "baseline": if prev.is_some() { "PREVIOUS_SCAN" } else { "NO_BASELINE" },
        "previous_scan_id": prev.as_ref().map(|p| p.id.clone()), "previous_by_reason": prev_map, "increases": ups,
    });
    let now = format!("{}: {total} files incomplete{}", c.id, nonzero(cur));
    let chk = match &prev {
        _ if total == 0 && ups.is_empty() => check("incomplete_reasons", "ok", format!("{}: no file incomplete", c.id)),
        // First scan of these roots with this policy (or the policy changed): informational.
        None => check(
            "incomplete_reasons",
            "info",
            format!("{now}; NO_BASELINE: no previous completed scan of the same roots and scan policy; recorded as the baseline"),
        ),
        Some(p) if ups.is_empty() => check(
            "incomplete_reasons",
            "ok",
            format!("{now}; no reason new or increased since previous comparable scan {} (same roots and scan policy)", p.id),
        ),
        Some(p) => {
            let what: Vec<String> = ups
                .iter()
                .map(|i| {
                    if i.previous == 0 {
                        format!("{} new ({})", i.reason, i.current)
                    } else {
                        format!("{} {} -> {}", i.reason, i.previous, i.current)
                    }
                })
                .collect();
            check(
                "incomplete_reasons",
                "warn",
                format!(
                    "{now}; new or increased against previous comparable scan {} (same roots and scan policy): {}",
                    p.id,
                    what.join(", ")
                ),
            )
        }
    };
    (chk, detail)
}

/// One line for a migration state other than CURRENT: state, versions, the reason and the
/// backup of the last failed attempt, and what to do.
pub(crate) fn migration_summary(m: &imvscan::state::migrate::MigrationState) -> String {
    let v = m.schema_version.map(|v| format!("schema v{v}")).unwrap_or_else(|| "schema unknown".into());
    let sup = m.supported_schema_version;
    match m.state {
        "MIGRATION_FAILED" => {
            let last = m.last.as_ref();
            format!(
                "MIGRATION_FAILED: {v}, this build uses v{sup}; last attempt at {} failed: {}; backup: {}; the database is \
                 unchanged; fix the cause and run `imvscan db migrate` (status: {})",
                last.map(|l| l.at.as_str()).unwrap_or("?"),
                last.and_then(|l| l.reason.as_deref()).unwrap_or("unknown"),
                last.and_then(|l| l.backup.as_deref()).unwrap_or("none taken"),
                m.status_file
            )
        }
        "MIGRATION_PENDING" => format!(
            "MIGRATION_PENDING: {v}, this build uses v{sup}; migrated automatically (after a backup) by the next writing command \
             (e.g. `imvscan scan`) or by `imvscan db migrate`"
        ),
        "UNSUPPORTED_NEWER" => format!("UNSUPPORTED_NEWER: {v} is newer than this build (v{sup}); refused, no downgrade"),
        other => format!("{other}: {v}{}", m.error.as_deref().map(|e| format!(": {e}")).unwrap_or_default()),
    }
}

/// The state-database checks of `report health` and `doctor`. Returns the structured
/// comparison of incomplete reasons when a completed scan exists.
fn db_checks(p: &Paths, db: &Db, depth: Depth<'_>, out: &mut Vec<Value>) -> Option<Value> {
    let v = imvscan::state::DB_SCHEMA_VERSION;
    match depth {
        Depth::Bounded => {
            out.push(check("state_database", "info", format!("the scan history can be read (schema {v}); its content was not checked")))
        }
        Depth::Full(_) => match db.quick_check() {
            Ok(r) if r == ["ok"] => out.push(check("state_database", "ok", format!("the scan history is in order (schema {v})"))),
            Ok(r) => out.push(check("state_database", "fail", r.join("; "))),
            Err(e) => out.push(undecided("state_database", "fail", e.to_string())),
        },
    }
    let mut incomplete = None;
    match (db.last_scan(false), db.last_scan(true)) {
        (Ok(Some(last)), Ok(lc)) => {
            if last.status == "interrupted" {
                out.push(check("last_scan", "warn", format!("most recent scan job {} was interrupted", last.id)));
            } else if last.status == "failed" {
                // Operational problem: the job began and ended with a configuration/internal error.
                out.push(check(
                    "last_scan",
                    "fail",
                    format!(
                        "most recent scan job {} FAILED (exit {}): {}",
                        last.id,
                        last.exit_code.unwrap_or(0),
                        last.failure_reason.as_deref().unwrap_or("no reason recorded")
                    ),
                ));
            } else if last.status == "running" {
                out.push(running_check("last_scan", &last));
            }
            match lc {
                Some(c) => {
                    let (inc_chk, inc) = incomplete_check(db, &c);
                    // Incomplete coverage warns only when a reason is new or increased.
                    let inc_level = inc_chk["level"].as_str().unwrap_or("warn").to_string();
                    let at = c.completed_at.clone().unwrap_or_default();
                    match c.result.as_deref() {
                        Some("INCOMPLETE") if c.files_incomplete == Some(0) => out.push(check(
                            "last_completed_scan",
                            "info",
                            format!("{} completed {at} INCOMPLETE (no file incomplete; {})", c.id, missing_analysis(p, &c)),
                        )),
                        Some("INCOMPLETE") => out.push(check(
                            "last_completed_scan",
                            &inc_level,
                            format!("{} completed {at} INCOMPLETE: some files were not fully checked", c.id),
                        )),
                        Some(result @ ("DETECTED" | "SUSPICIOUS")) => {
                            // The detections are a security finding, reported separately and never as an
                            // operational failure. Verdict and coverage are independent: a DETECTED scan
                            // with incomplete files says so.
                            match c.files_incomplete {
                                None => out.push(undecided(
                                    "last_completed_scan",
                                    "info",
                                    format!("{} completed {at} {result} (coverage UNKNOWN: incomplete files not recorded)", c.id),
                                )),
                                Some(0) => out.push(check(
                                    "last_completed_scan",
                                    "ok",
                                    format!("{} completed {at} {result} (no file incomplete)", c.id),
                                )),
                                Some(n) => out.push(check(
                                    "last_completed_scan",
                                    &inc_level,
                                    format!("{} completed {at} {result} (coverage PARTIAL: {n} files incomplete)", c.id),
                                )),
                            }
                            let suspicious = c.files_suspicious.unwrap_or(0);
                            let mut what = Vec::new();
                            if result == "DETECTED" {
                                what.push(format!("DETECTIONS in {} file(s)", c.files_detected.unwrap_or(0)));
                            }
                            if suspicious > 0 {
                                what.push(format!("SUSPICIOUS code in {suspicious} file(s)"));
                            }
                            let text = format!("{} completed {at} with {}", c.id, what.join(" and "));
                            let see = "imvscan report detections";
                            let lines = vec![format!("{text}. To see them:"), see.into()];
                            out.push(security_check("security_findings", format!("{text}: review `{see}`"), lines));
                        }
                        Some("TEST_FILE") => out.push(check(
                            "last_completed_scan",
                            &inc_level,
                            format!(
                                "{} completed {at}: {TEST_FILE_LABEL} in {} file(s), harmless; {} file(s) incomplete",
                                c.id,
                                c.files_test.unwrap_or(0),
                                c.files_incomplete.unwrap_or(0)
                            ),
                        )),
                        Some("COMPLETE_NO_MATCH") => out.push(check(
                            "last_completed_scan",
                            "ok",
                            format!("{} completed {at} with NO MATCH (no malware rule matched, no file incomplete)", c.id),
                        )),
                        other => out.push(undecided(
                            "last_completed_scan",
                            "warn",
                            format!("{} completed {at} with an unknown result ({})", c.id, other.unwrap_or("none")),
                        )),
                    }
                    if let Some(n) = c.files_other_findings.filter(|n| *n > 0) {
                        let files = OtherFindings { files: n.unsigned_abs(), ..Default::default() }.files_text();
                        out.push(check(
                            OTHER_FINDINGS_CHECK,
                            "info",
                            format!("{} completed {at} with {files}, not malware: review `imvscan report detections`", c.id),
                        ));
                    }
                    let age = c
                        .completed_at
                        .as_deref()
                        .and_then(imvscan::metrics::parse_rfc3339)
                        .map(|t| imvscan::state::jobs::unix_now().saturating_sub(t));
                    const AGE: &str = "last_completed_scan_age";
                    let said = |t: &str| format!("{}: {t}", c.id);
                    out.push(match (age, &c.completed_at) {
                        (Some(s), _) if s < 0 => {
                            undecided(AGE, "warn", said("age not known, the clock of this system is before the completion time"))
                        }
                        (Some(s), _) => check(AGE, "ok", said(&format!("completed {s} s ago"))),
                        (None, Some(_)) => undecided(AGE, "warn", said("age not known, the recorded completion time cannot be read")),
                        (None, None) => undecided(AGE, "info", said("completion time not recorded")),
                    });
                    out.push(inc_chk);
                    incomplete = Some(inc);
                    if let Some(nu) = not_unpacked_check(p, &c) {
                        out.push(nu);
                    }
                }
                None => out.push(undecided("last_completed_scan", "warn", "no completed scan recorded")),
            }
            // Earlier jobs still recorded as running (the most recent one is `last_scan`).
            match db.running_scans() {
                Ok(rows) => {
                    for r in rows.iter().filter(|r| r.id != last.id) {
                        out.push(running_check("running_job", r));
                    }
                }
                Err(e) => out.push(undecided("running_job", "fail", e.to_string())),
            }
        }
        (Ok(None), _) => out.push(undecided("last_scan", "warn", "no scan recorded")),
        (Err(e), _) | (_, Err(e)) => out.push(undecided("last_scan", "fail", e.to_string())),
    }
    match db.uncovered_findings() {
        Ok(v) => {
            let days = imvscan::config::Loaded::load(p, &Default::default()).map_or(90, |l| l.config.state.retention_days);
            for u in v {
                let text = format!(
                    "{} ended early, but {}: review `{}`. A complete scan that can read these files ends this message: `{}`; \
                     else it stays until the record is removed after {days} days (state.retention_days)",
                    u.id,
                    u.found(),
                    u.command(),
                    u.scan_again() + u.condition()
                );
                let named = u.directories().iter().map(|d| format!(". DIRECTORY: {d}")).collect::<String>();
                let mut lines = u.lines();
                lines.push(format!("Else it stays until the record is removed after {days} days (state.retention_days)"));
                out.push(security_check("security_findings", text + &named, lines));
            }
        }
        Err(e) => out.push(undecided("last_scan", "fail", format!("the findings of scans that ended early cannot be read: {e}"))),
    }
    match imvscan::state::postponed::open(db) {
        Ok(Some(o)) => out.push(check("postponed_scans", "warn", o.text())),
        Ok(None) => {}
        Err(e) => out.push(undecided("postponed_scans", "fail", e.to_string())),
    }
    match imvscan::maintenance::still_open(db) {
        Ok(Some(t)) => out.push(check("expected_scan", "warn", t)),
        Ok(None) => {}
        Err(e) => out.push(undecided("expected_scan", "fail", e.to_string())),
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    if imvscan::feeds::view::timer(p, MAINTENANCE) == Some(true) {
        match imvscan::maintenance::silent(db, now) {
            Ok(Some(t)) => {
                let at = imvscan::state::postponed::time(t);
                let text =
                    format!("maintenance is switched on, but its last run was at {at}. See: systemctl status imvscan-maintenance.timer");
                out.push(check("maintenance", "warn", text));
            }
            Ok(None) => {
                let made = std::fs::metadata(p.db_file()).and_then(|m| m.created()).ok();
                // A file system that does not record it: as if it were new, so nothing is said.
                let made = made.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(now, |d| d.as_secs() as i64);
                let on = imvscan::feeds::view::timer_since(p, MAINTENANCE);
                match on.map(|on| imvscan::maintenance::never_ran(db, on, made, now)) {
                    Some(Ok(true)) => out.push(check(
                        "maintenance",
                        "warn",
                        "maintenance is switched on, but no run is recorded: it may not start. See: systemctl status imvscan-maintenance.timer \
                         imvscan-maintenance.service",
                    )),
                    Some(Err(e)) => out.push(undecided("maintenance", "warn", e.to_string())),
                    _ => {}
                }
            }
            Err(e) => out.push(undecided("maintenance", "warn", e.to_string())),
        }
    }
    // A later completed scan ends these warnings; the numbers stay for information.
    let since = if matches!(db.last_finished_scan(), Ok(Some(s)) if s.status == "complete") { "info" } else { "warn" };
    let counters = db.counters();
    let total = |name: &str| counters.as_ref().ok().and_then(|c| c.get(name).copied()).unwrap_or(0);
    let n = total("scans_interrupted_total");
    if n > 0 {
        out.push(check("interrupted_scans", since, format!("{n} scan job(s) interrupted in total")));
    }
    match db.scans_with_saved_findings() {
        Ok(scans) => {
            if let Some((id, n)) = scans.first() {
                let more = if scans.len() > 1 { format!("; {} earlier scan(s) too", scans.len() - 1) } else { String::new() };
                out.push(check(
                    "saved_findings",
                    since,
                    format!(
                        "scan {id} ended without a report and had saved findings in {n} file(s): `{}`{more}",
                        command("imvscan report detections", id, "SCAN")
                    ),
                ));
            }
        }
        Err(e) => out.push(undecided("saved_findings", "warn", e.to_string())),
    }
    let n = total("scans_failed_total");
    if n > 0 {
        out.push(check("failed_scans", since, format!("{n} scan job(s) failed in total")));
    }
    if let Err(e) = &counters {
        out.push(undecided("failed_scans", "warn", format!("the numbers of interrupted and failed scans cannot be read: {e}")));
    }
    incomplete
}

fn print_checks(checks: &[Value]) {
    for c in checks {
        let label = format!("[{:<5}] {:<24} ", c["level"].as_str().unwrap_or("").to_uppercase(), c["check"].as_str().unwrap_or(""));
        let lines = c[LINES].as_array().map(|l| l.iter().filter_map(Value::as_str).map(str::to_string).collect());
        outln!("{}", block(&label, &lines.unwrap_or_else(|| vec![c["detail"].as_str().unwrap_or("").to_string()])));
    }
}

/// Operational status only: security findings never change it (see `security_status`). A level that is not known here is
/// never taken for ok.
fn overall(checks: &[Value]) -> &'static str {
    let checks: Vec<&Value> = checks.iter().filter(|c| c["category"] != "security").collect();
    if checks.iter().any(|c| c["level"] == "fail") {
        "fail"
    } else if checks.iter().any(|c| c["level"] != "ok" && c["level"] != "info") {
        "warn"
    } else {
        "ok"
    }
}

/// Files with findings that are not malware in the latest completed scan. No security finding and no failure.
const OTHER_FINDINGS_CHECK: &str = "other_findings";

fn health(p: &Paths, json_out: bool, depth: Depth<'_>, record: bool) -> i32 {
    let started_at = imvscan::state::now();
    let mut checks = vec![match imvscan::config::Loaded::load(p, &Default::default()) {
        Ok(l) if !l.warnings.is_empty() => check("configuration", "warn", l.warnings.join("; ")),
        Ok(l) => check("configuration", "ok", format!("schema v{}", l.schema_version)),
        Err(e) => undecided("configuration", "fail", e.to_string()),
    }];
    let (more, incomplete) = health_checks(p, depth);
    if matches!(depth, Depth::Full(gate) if gate.refused()) {
        // What was not read to its end is neither in order nor damaged. The caller says that it did not finish.
        return imvscan::reporting::EXIT_INCOMPLETE;
    }
    checks.extend(more);
    if record {
        record_verification(p, started_at, &checks);
    }
    let stateful = imvscan::config::Loaded::load(p, &Default::default()).map_or(true, |l| l.config.state.enabled);
    let o = overall(&checks);
    // Rules that the first scan prepares are missing: a failure for monitoring, as ever, and nothing that is broken.
    let mut first = o == "fail" && before_first_scan(p, stateful);
    if first && !json_out {
        expect_first_scan(p, &mut checks);
        first = overall(&checks) != "fail";
    }
    // Nothing is known about the files before a scan has completed, whatever else is broken.
    let scanned = Db::open_read(&p.db_file()).is_ok_and(|db| matches!(db.last_scan(true), Ok(Some(_))));
    let sec = if checks.iter().any(|c| c["category"] == "security") { "findings" } else { "none" };
    let ver = verification(p, depth);
    let partial = incomplete.as_ref().and_then(|i| i["files_incomplete"].as_i64()).unwrap_or(0);
    if json_out {
        let mig = imvscan::state::migrate::migration_state(&p.db_file());
        let mut v = json!({ "status": o, "security_status": sec, "completeness": completeness(&checks), "verification": ver, "migration": mig, "checks": for_programs(&checks) });
        if let Some(i) = incomplete.filter(|i| !i.is_null()) {
            v["incomplete"] = i;
        }
        print_json(&v);
    } else {
        print_checks(&checks);
        print_verification(&ver);
        print_completeness(&completeness(&checks));
        if first {
            outln!("Health     : INITIALIZATION REQUIRED, exit {EXIT_CONFIG}: the first scan prepares the rules");
        } else {
            outln!("Health     : {}  (operational)", o.to_uppercase());
        }
        outln!(
            "Security   : {}{}",
            if !scanned && sec != "findings" {
                format!("not known, no scan has completed yet. Next: {}", "imvscan scan DIRECTORY")
            } else if sec == "findings" {
                "FINDINGS — see the lines with ALERT (not a service failure)".into()
            } else if checks.iter().any(|c| c["check"] == OTHER_FINDINGS_CHECK) {
                "no detections in the latest completed scan, but other findings (see above)".into()
            } else {
                "no findings in the latest completed scan".into()
            },
            if partial > 0 { format!("; its coverage was PARTIAL: {partial} file(s) incomplete") } else { String::new() }
        );
    }
    if o == "fail" { EXIT_CONFIG } else { 0 }
}

pub fn stats(p: &Paths, days: u32, json_out: bool) -> i32 {
    let db = tryc!(open_db(p));
    let since = imvscan::state::jobs::unix_now() - days as i64 * 86_400;
    let rows = tryc!(db.scans_since(since).map_err(|e| e.to_string()));
    let counters = tryc!(db.counters().map_err(|e| e.to_string()));
    let done: Vec<&ScanRow> = rows.iter().filter(|r| r.status == "complete").collect();
    let sum = |f: fn(&ScanRow) -> Option<i64>| done.iter().filter_map(|r| f(r)).sum::<i64>();
    let mut walls: Vec<i64> = done.iter().filter_map(|r| r.wall_ms).collect();
    walls.sort();
    let pct = |q: f64| if walls.is_empty() { None } else { Some(walls[((walls.len() - 1) as f64 * q).round() as usize]) };
    let by_coverage = |c: &str| done.iter().filter(|x| x.file_coverage() == c).count();
    let by_result = |r: &str| done.iter().filter(|x| x.result.as_deref() == Some(r)).count();
    let discovered = sum(|r| r.files_discovered);
    let out = json!({
        "window_days": days,
        "scans": { "total": rows.len(), "complete": done.len(),
                   "interrupted": rows.iter().filter(|r| r.status == "interrupted").count(),
                   "running": rows.iter().filter(|r| r.status == "running").count(),
                   "failed": rows.iter().filter(|r| r.status == "failed").count(),
                   "clean": by_result("COMPLETE_NO_MATCH"), "detected": by_result("DETECTED"), "suspicious": by_result("SUSPICIOUS"),
                   "test_file": by_result("TEST_FILE"),
                   "incomplete": by_result("INCOMPLETE") },
        // Operational outcome of the jobs (did the scanner work?) …
        "jobs": { "completed": done.len(),
                  "interrupted": rows.iter().filter(|r| r.status == "interrupted").count(),
                  "failed": rows.iter().filter(|r| r.status == "failed").count(),
                  "running": rows.iter().filter(|r| r.status == "running").count() },
        // … versus the security result of the completed ones (what did it find?).
        "security_results": { "clean": by_result("COMPLETE_NO_MATCH"), "detected": by_result("DETECTED"), "suspicious": by_result("SUSPICIOUS"),
                              "test_file": by_result("TEST_FILE"),
                              "incomplete": by_result("INCOMPLETE") },
        // File coverage of the completed scans, independent of the result: a scan with
        // detections and incomplete files counts as partial here.
        "file_coverage": { "complete": by_coverage(FILE_COVERAGE_COMPLETE), "partial": by_coverage(FILE_COVERAGE_PARTIAL),
                           "unknown": by_coverage(FILE_COVERAGE_UNKNOWN) },
        "files": { "discovered": discovered, "cache_hit": sum(|r| r.files_cache_hit), "hash_reevaluated": sum(|r| r.files_hash_reevaluated),
                   "incomplete": sum(|r| r.files_incomplete), "detected": sum(|r| r.files_detected),
                   // Null: no scan of the window has this number. Scans without it are counted, not added as 0.
                   "suspicious": done.iter().filter_map(|r| r.files_suspicious).reduce(|a, b| a + b),
                   "scans_without_suspicious_count": done.iter().filter(|r| r.files_suspicious.is_none()).count(),
                   "test_files": sum(|r| r.files_test),
                   "cache_hit_ratio": if discovered > 0 { sum(|r| r.files_cache_hit) as f64 / discovered as f64 } else { 0.0 } },
        "bytes_read": sum(|r| r.bytes_read),
        "wall_ms": { "p50": pct(0.5), "p95": pct(0.95), "max": walls.last() },
        "peak_rss_bytes_max": done.iter().filter_map(|r| r.peak_rss_bytes).max(),
        "cumulative_counters": counters,
        "note": "window figures come from scan records (subject to retention); cumulative counters are never pruned",
    });
    if json_out {
        print_json(&out);
    } else {
        let (j, r) = (&out["jobs"], &out["security_results"]);
        outln!("Window     : last {days} day(s)");
        outln!(
            "Jobs       : {} total  {} completed  {} interrupted  {} failed  (operational)",
            out["scans"]["total"],
            j["completed"],
            j["interrupted"],
            j["failed"]
        );
        outln!(
            "Results    : no match {}  detected {}  suspicious {}  test file {}  incomplete {}  (security; findings, not failures)",
            r["clean"],
            r["detected"],
            r["suspicious"],
            r["test_file"],
            r["incomplete"]
        );
        let k = &out["file_coverage"];
        outln!(
            "Coverage   : complete {}  partial {}  unknown {}  (files; independent of the result)",
            k["complete"],
            k["partial"],
            k["unknown"]
        );
        let f = &out["files"];
        outln!(
            "Files      : discovered {}  cache reused {} ({:.1}%)  incomplete {}  detected {}  suspicious {}  test files {}",
            f["discovered"],
            f["cache_hit"],
            f["cache_hit_ratio"].as_f64().unwrap_or(0.0) * 100.0,
            f["incomplete"],
            f["detected"],
            match (f["suspicious"].as_i64(), f["scans_without_suspicious_count"].as_u64().unwrap_or(0)) {
                (None, _) => "not known".to_string(),
                (Some(n), 0) => n.to_string(),
                (Some(n), gaps) => format!("{n} (not known for {gaps} scan(s))"),
            },
            f["test_files"]
        );
        outln!("Wall time  : p50 {} ms  p95 {} ms  max {} ms", out["wall_ms"]["p50"], out["wall_ms"]["p95"], out["wall_ms"]["max"]);
        for a in early_alerts(&db) {
            outln!("{}", block("ALERT      : ", &a));
        }
    }
    0
}

/// The answer of a query for `status`. One that failed is named in `not_known`, so that nothing is missing without a word.
fn known<T: Default>(answer: Option<Result<T, imvscan::state::StateError>>, what: &str, not_known: &mut Vec<Value>) -> T {
    match answer.transpose() {
        Ok(v) => v.unwrap_or_default(),
        Err(e) => {
            not_known.push(json!({ "what": what, "reason": e.to_string() }));
            T::default()
        }
    }
}

pub fn status(p: &Paths, json_out: bool) -> i32 {
    let cur = generation::current(p).ok().flatten();
    let f = p.db_file();
    let mut not_known = Vec::new();
    let db = known(f.exists().then(|| Db::open_read(&f).map(Some)), "scan_history", &mut not_known);
    let db = db.as_ref();
    let mig = imvscan::state::migrate::migration_state(&f);
    let last = known(db.map(|d| d.last_scan(false)), "last_scan", &mut not_known);
    let last_complete = known(db.map(|d| d.last_scan(true)), "last_completed_scan", &mut not_known);
    let manifest = cur.as_ref().and_then(|id| generation::read_manifest(p, id).ok());
    let e = Evaluator::new(p).check_active(manifest.as_ref());
    let (installation, rights_missing) = installation(p);
    let early = known(db.map(Db::uncovered_findings), "early_findings", &mut not_known);
    let review = early.first().map(|u| u.command());
    let postponed = known(db.map(imvscan::state::postponed::open), "postponed_scans", &mut not_known);
    let maintained = known(db.map(imvscan::maintenance::last_run), "last_maintenance", &mut not_known);
    let stopped = last.as_ref().filter(|r| r.status != "complete" && r.status != "running");
    let again = stopped.map(|r| scan_command(&r.roots));
    let next = match (installation["state"].as_str(), last_complete.as_ref().and_then(|r| r.result.as_deref())) {
        _ if rights_missing => "sudo imvscan status",
        _ if review.is_some() => review.as_deref().unwrap_or_default(),
        _ if !not_known.is_empty() => "imvscan doctor",
        // The result that is shown is an older one.
        _ if again.is_some() => again.as_ref().map(|a| a.0.as_str()).unwrap_or_default(),
        (Some("FAILURE" | "WARNING"), _) => "imvscan doctor",
        (_, None) => "imvscan scan <directory>",
        _ => "imvscan report latest",
    };
    let out = json!({
        "mode": p.mode,
        "version": imvscan::reporting::build_info().engine_version,
        "active_generation": cur,
        "not_used": e.not_used,
        "warnings": e.warnings,
        "state_database": if db.is_some() { json!(f) } else { Value::Null },
        "migration": mig,
        "last_scan": last.as_ref().map(|r| json!({ "id": r.id, "status": shown_status(r), "result": r.result, "started_at": r.started_at })),
        "last_completed_scan": last_complete.as_ref().map(|r| json!({ "id": r.id, "result": r.result,
            "verdict": row_verdict(p, r), "file_coverage": r.file_coverage(), "completed_at": r.completed_at,
            "files_scanned": r.files_scanned, "files_detected": r.files_detected, "files_test": r.files_test,
            "files_other_findings": r.files_other_findings })),
        "postponed_scans": postponed,
        "not_known": not_known,
        "waiting_updates": waiting_updates(p),
        "maintenance": { "timer": imvscan::feeds::view::timer(p, MAINTENANCE), "last_run": maintained.map(imvscan::state::postponed::time) },
        "metrics_dir": p.metrics,
        "installation": installation,
        "rules": crate::status_views::rules(p),
        "included_rules": generation::included::included_rules(p, &imvscan::state::now()[..10]),
        "full_verification": last_verification(p).unwrap_or_else(|| imvscan::state::verified::NOT_PERFORMED.into()),
        "next_step": next,
    });
    if json_out {
        print_json(&out);
    } else {
        let open = postponed.as_ref().map(imvscan::state::postponed::Open::text);
        use imvscan::feeds::{Registry, view};
        let daily = view::updated_daily(p, &Registry::load_usable(p).0, &imvscan::state::now()[..10]).len();
        let daily = daily_update_text(view::timer(p, UPDATE), daily);
        let mut text = crate::status_views::status_text(&out, rights_missing, &early, open.as_deref(), &daily);
        // What DIRECTORY in the next step stands for.
        for d in again.iter().filter(|a| a.0 == next).flat_map(|a| a.1) {
            text += &format!("  DIRECTORY: {}\n", field(d));
        }
        crate::output::text(&text);
        // Without the rights the text above says it already: the history cannot be read.
        if !matches!(mig.state, "CURRENT" | "NO_DATABASE") && !(rights_missing && mig.state == "UNREADABLE") {
            outln!("\nDatabase   : {}", field(&migration_summary(&mig)));
        }
    }
    0
}

/// Name of the timer for the work between scans.
const MAINTENANCE: &str = "imvscan-maintenance";
/// Name of the timer for new files of the providers that the administrator set up.
const UPDATE: &str = "imvscan-update";

/// The daily update as `status` shows it: for whom it works, and that the included rules are not among its work.
fn daily_update_text(timer: Option<bool>, providers: usize) -> String {
    let what = match (timer, providers) {
        (None, _) => "Not part of this installation".to_string(),
        (Some(false), _) => "Off (imvscan-update.timer), for optional providers only".into(),
        (Some(true), 0) => "On (imvscan-update.timer), but no optional provider is set up, so it does nothing".into(),
        (Some(true), n) => format!("On (imvscan-update.timer), for {n} optional provider{}", if n == 1 { "" } else { "s" }),
    };
    format!("{what}. It does not renew the included rules")
}

/// Checks of `doctor` that depend on when a scan ran and how it ended, not on the installation.
const SCAN_CHECKS: &[&str] = &[
    "postponed_scans",
    "expected_scan",
    "last_scan",
    "last_completed_scan",
    "last_completed_scan_age",
    "incomplete_reasons",
    "containers_not_unpacked",
    "security_findings",
    OTHER_FINDINGS_CHECK,
    "interrupted_scans",
    "saved_findings",
    "failed_scans",
    "running_job",
    "metrics_snapshot",
];

/// The state of the installation for `status`: what `doctor` finds, without the checks of the scans. With
/// active rules it is ready before the first scan too.
fn installation(p: &Paths) -> (Value, bool) {
    let (checks, first) = doctor_checks(p);
    let checks: Vec<Value> = checks.into_iter().filter(|c| !SCAN_CHECKS.contains(&c["check"].as_str().unwrap_or(""))).collect();
    let state = match overall(&checks) {
        "fail" => "FAILURE",
        _ if first && !matches!(generation::current(p), Ok(Some(_))) => "INITIALIZATION_REQUIRED",
        "warn" => "WARNING",
        _ => "READY",
    };
    // The worst level of every check name.
    let rank = |l: &str| ["ok", "info", "warn", "fail"].iter().position(|x| *x == l).unwrap_or(3);
    let mut levels: BTreeMap<String, &str> = BTreeMap::new();
    for c in &checks {
        let l = c["level"].as_str().unwrap_or("fail");
        let e = levels.entry(c["check"].as_str().unwrap_or("").to_string()).or_insert(l);
        if rank(l) > rank(e) {
            *e = l;
        }
    }
    (json!({ "state": state, "checks": levels }), rights_missing(&checks))
}

/// A check failed because this user may not read or write something: the state is not known then.
fn rights_missing(checks: &[Value]) -> bool {
    checks.iter().any(|c| c["level"] == "fail" && !crate::permission_hint(c["detail"].as_str().unwrap_or("")).is_empty())
}

/// Effective (euid/egid, ACLs, read-only mounts, immutable flag) write and search access,
/// decided by the kernel without writing anything.
fn writable(dir: &std::path::Path) -> rustix::io::Result<()> {
    use rustix::fs::{Access, AtFlags, CWD, accessat};
    accessat(CWD, dir, Access::WRITE_OK | Access::EXEC_OK, AtFlags::EACCESS)
}

/// Read-only directory check: existence, type, mode, owner and effective write access.
/// A missing directory is a finding; it is never created here. `state`: it is the state directory
/// and scans use it.
fn dir_check(name: &str, dir: &std::path::Path, state: bool) -> Value {
    use std::os::unix::fs::MetadataExt;
    let d = dir.display();
    match std::fs::metadata(dir) {
        Ok(m) if !m.is_dir() => check(name, "fail", format!("{d} exists but is not a directory")),
        Ok(m) => {
            let (mode, uid) = (m.mode() & 0o7777, m.uid());
            match writable(dir) {
                Err(e) => check(name, "fail", format!("{d} is not writable by this user: {e} (mode {mode:04o}, owner uid {uid})")),
                // The scan refuses this state directory, so a warning would be wrong.
                Ok(()) if state && imvscan::state::refuse_world_writable(dir, mode).is_err() => check(
                    name,
                    "fail",
                    format!(
                        "{d} is world-writable (mode {mode:04o}, owner uid {uid}): every scan is refused; make it private (chmod 0700)"
                    ),
                ),
                // World-writable without the sticky bit: anyone could replace state or reports.
                Ok(()) if mode & 0o002 != 0 && mode & 0o1000 == 0 => {
                    check(name, "warn", format!("{d} writable, but world-writable (mode {mode:04o}, owner uid {uid})"))
                }
                Ok(()) => check(name, "ok", format!("{d} writable (mode {mode:04o}, owner uid {uid})")),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The first command that needs it creates it: can it?
            match dir.ancestors().skip(1).find(|a| a.exists()) {
                Some(a) => match writable(a) {
                    Ok(()) => check(
                        name,
                        "warn",
                        format!("{d} does not exist yet; the first command that needs it creates it ({} is writable)", a.display()),
                    ),
                    Err(e) => {
                        check(name, "fail", format!("{d} does not exist and cannot be created: {} is not writable: {e}", a.display()))
                    }
                },
                None => check(name, "fail", format!("{d} does not exist and has no existing parent directory")),
            }
        }
        Err(e) => undecided(name, "fail", format!("{d}: {e}")),
    }
}

/// The files of the state database as a writing command checks them before it opens them: one that
/// this user cannot write stops every scan, and so does a network file system.
fn db_file_check(db: &std::path::Path) -> Option<Value> {
    let place = db.parent().and_then(|d| imvscan::state::refuse_network(d).err());
    place.or_else(|| imvscan::state::unwritable(db)).map(|e| check("state_database_access", "fail", format!("{e}; every scan fails")))
}

/// The configured scan roots, which a scan without paths uses.
fn roots_check(cfg: &imvscan::config::Config) -> Value {
    let roots: Vec<std::path::PathBuf> = cfg.scan.roots.iter().map(Into::into).collect();
    if roots.is_empty() {
        return check("scan_roots", "info", "scan.roots is empty: `imvscan scan` needs paths on the command line");
    }
    if let Err(e) = scanjob::refuse_missing_roots(&roots) {
        return check("scan_roots", "fail", format!("a scan without paths is refused: {e}"));
    }
    let missing: Vec<String> = scanjob::missing_roots(&roots).iter().map(|p| p.display().to_string()).collect();
    match scanjob::refuse_pseudo_roots(&scanjob::resolve_roots(&roots).0) {
        Ok(()) if !missing.is_empty() => {
            check("scan_roots", "warn", format!("{}; every scan without paths is INCOMPLETE", operator::missing_paths_text(&missing)))
        }
        Ok(()) => check("scan_roots", "ok", format!("{} configured", roots.len())),
        Err(e) => check("scan_roots", "fail", format!("a scan without paths is refused: {e}")),
    }
}

/// Prints the result of `selftest`.
pub fn selftest(t: &imvscan::selftest::Selftest, json_out: bool) {
    use imvscan::selftest::{InstalledStatus, Status};
    if json_out {
        return print_json(&json!(t));
    }
    let word = |s: Status| match s {
        Status::Passed => "PASSED",
        Status::Failed => "FAILED",
        Status::NotRun => "NOT RUN",
    };
    for s in &t.steps {
        outln!("[{:<7}] {:<18} {}", word(s.status), s.step.replace('_', " "), field(&s.detail));
    }
    let r = &t.installed_rules;
    let state = match r.status {
        InstalledStatus::Active => "ACTIVE",
        InstalledStatus::NotPrepared => "NOT PREPARED YET",
        InstalledStatus::Failed => "FAILED",
        InstalledStatus::NotChecked => "NOT CHECKED",
    };
    let id = r.generation.as_deref().map(|g| format!(" (generation {g})")).unwrap_or_default();
    outln!("Scanner    : {}", word(t.engine));
    outln!("Rules      : {state}: {}{}", field(&r.detail), field(&id));
    outln!("Selftest   : {}", if t.interrupted { "INTERRUPTED" } else { word(t.result) });
    outln!("{}", t.meaning);
}

/// The checks of `doctor`, and whether this is a first start: strictly read-only (nothing is created or written,
/// including the state database).
/// Whether the installed files are those of the package. Only the package manager can tell, and iMVScan starts no other
/// program, so the check names the command. `exe`: this program; `has`: does this file exist.
fn package_check(exe: Option<&Path>, has: impl Fn(&str) -> bool) -> Value {
    let command = if exe != Some(Path::new("/usr/bin/imvscan")) {
        None
    } else if has("/var/lib/dpkg/info/imvscan.list") {
        Some("dpkg --verify imvscan")
    } else if has("/usr/lib/sysimage/rpm") || has("/var/lib/rpm") {
        Some("rpm -V imvscan")
    } else {
        None
    };
    let text = match command {
        Some(c) => format!("NOT TESTED: iMVScan starts no other program. To compare the installed files with the package: {c}"),
        None => "NOT APPLICABLE: this program is not at the place where a package installs it, or no package database was found".into(),
    };
    check("package_files", "info", text)
}

/// Under `auto`: whether the kernel says how long programs wait. Without that a scan is slower than it has to be, and nothing else is wrong.
fn pressure_check(known: bool) -> Value {
    if known {
        return check("server_load", "ok", "the kernel says how long programs wait: a scan slows down when others need the server");
    }
    let text = "this kernel does not say how long programs wait (/proc/pressure), so a scan always works with at most half of its workers and reads for \
                at most half of the time. RHEL, AlmaLinux and Rocky Linux switch this off; the kernel option psi=1 and a restart of the \
                server switch it on";
    check("server_load", "info", text)
}

/// Under `auto`: the setting for the workers is more than this process has CPUs.
fn workers_check(set: usize, cpus: usize) -> Option<Value> {
    let text = format!(
        "scan.workers is {set}, but this program may use only {cpus} CPU(s) here. With governor.preset = \"auto\" a scan never uses more \
         workers than CPUs"
    );
    (set > cpus).then(|| check("workers", "info", text))
}

/// Under `auto`: whether the disk requests of a scan are counted, so that those of others can be told from them.
fn neighbours_check(counted: bool) -> Value {
    if counted {
        return check(
            "small_neighbours",
            "ok",
            "the cgroup of this session counts disk requests: a scan here also notices a neighbour with few bytes",
        );
    }
    let text = "the cgroup of this session does not count disk requests, which is usual: a scan here notices other programs on the disks only from \
                256 KiB per second on. A small database below that is not noticed";
    check("small_neighbours", "info", text)
}

/// Under `auto`: configured directories on storage where the use of others cannot be seen.
fn unseen_storage_check(unseen: &[String]) -> Option<Value> {
    let text = format!(
        "{}: whether other programs use this storage cannot be seen, for example network storage. If programs wait for it, a scan reads for at most \
         half of the time, and it pauses only when all of them stand still",
        operator::some_paths(unseen, unseen.len() as u64)
    );
    (!unseen.is_empty()).then(|| check("storage", "info", text))
}

/// With `scan.cross_mounts`: the network file systems below the configured directories, which a scan leaves out all the same.
fn network_mounts_check(roots: &[std::path::PathBuf], mounts: &[imvscan::platform::topology::Mount]) -> Option<Value> {
    let below = |m: &Path| roots.iter().any(|r| m != r && m.starts_with(r)) && !roots.iter().any(|r| r.starts_with(m));
    let network = mounts.iter().filter(|m| imvscan::platform::topology::network_endpoint(&m.fstype, &m.source).is_some());
    let left_out: Vec<String> = network.map(|m| &m.mount_point).filter(|m| below(m)).map(|m| m.display().to_string()).collect();
    let text = format!(
        "{}: network file systems are not scanned with the directory above them, also with scan.cross_mounts. To scan one, name it in scan.roots \
         or on the command line",
        operator::some_paths(&left_out, left_out.len() as u64)
    );
    (!left_out.is_empty()).then(|| check("network_mounts", "info", text))
}

/// The memory that the kernel lets this process use, as a scan checks it before it starts. A scan from a systemd unit or in a container
/// can have another limit than this command.
fn memory_room_check(room: &scanjob::MemoryRoom, need: u64) -> Option<Value> {
    use scanjob::MemoryFit;
    let fit = room.fit(need);
    let text = fit.text(need)?;
    Some(match fit {
        MemoryFit::AboveLimit(_) => check(
            "memory_limit",
            "fail",
            format!("{text}. A scan started like this command is refused. Raise that limit, or lower scan.workers or scan.max_body_size"),
        ),
        MemoryFit::LimitNotKnown => undecided("memory_limit", "warn", text),
        MemoryFit::Fits | MemoryFit::AboveFree(_) => check("memory_limit", "warn", text),
    })
}

fn doctor_checks(p: &Paths) -> (Vec<Value>, bool) {
    use imvscan::platform::psi::Resource;
    let mut checks = Vec::new();
    let mut stateful = true;
    match imvscan::config::Loaded::load(p, &Default::default()) {
        Ok(l) => {
            stateful = l.config.state.enabled;
            checks.push(roots_check(&l.config));
            if l.config.scan.cross_mounts {
                let roots: Vec<std::path::PathBuf> = l.config.scan.roots.iter().map(Into::into).collect();
                checks.extend(match imvscan::platform::topology::own_mounts() {
                    Some(mounts) => network_mounts_check(&scanjob::resolve_roots(&roots).0, &mounts),
                    None => Some(undecided("network_mounts", "info", "the list of mounts (/proc/self/mountinfo) cannot be read")),
                });
            }
            if l.config.governor.preset != imvscan::governor::Preset::Manual {
                let known = |r| imvscan::platform::psi::read_host(Path::new("/proc"), r).is_known();
                checks.push(pressure_check([Resource::Cpu, Resource::Memory, Resource::Io].into_iter().all(known)));
                let cpus = std::thread::available_parallelism().map_or(1, usize::from);
                checks.extend(workers_check(l.config.scan.workers, cpus));
                let own = imvscan::platform::cgroup::Cgroup::locate(Path::new("/proc"), Path::new("/sys/fs/cgroup"));
                let unseen = |r: &&String| {
                    let domain = imvscan::governor::kernel::storage_domain(Path::new(r), None);
                    !matches!(domain, imvscan::platform::topology::StorageDomain::Device { ref disks, .. } if !disks.is_empty())
                };
                let unseen: Vec<String> = l.config.scan.roots.iter().filter(unseen).map(|r| r.to_string()).collect();
                checks.extend(unseen_storage_check(&unseen));
                checks.push(neighbours_check(own.as_ref().and_then(|c| c.io_stat()).is_known()));
            }
            if let Err(e) = scanjob::check_settings(&l.config) {
                checks.push(check("scan_settings", "fail", e.to_string()));
            }
            let files = if l.files.is_empty() { "defaults only".into() } else { l.files.join(", ") };
            checks.push(if l.warnings.is_empty() {
                check("configuration", "ok", format!("schema v{}; files: {files}", l.schema_version))
            } else {
                check("configuration", "warn", format!("{}; files: {files}", l.warnings.join("; ")))
            });
            let (b, target) = (l.config.limits.memory_budget_mib, scanjob::MEMORY_TARGET_MIB);
            let cpus = std::thread::available_parallelism().map_or(1, usize::from);
            let active = active_manifest(p);
            if let Err(e) = &active {
                checks.push(undecided("memory_limit", "info", format!("the memory that the active rules need is not known: {e}")));
            }
            if let Ok(Some(m)) = active {
                // As the scan checks it: the PHP analysis is on by default.
                let s = &l.config.scan;
                let need = scanjob::memory_need(m.load_peak_rss_bytes, s.workers, s.max_body_size, true).div_ceil(1 << 20);
                let start = scanjob::memory_need(m.load_peak_rss_bytes, scanjob::start_workers(&l.config, cpus), s.max_body_size, true);
                checks.extend(memory_room_check(&scanjob::MemoryRoom::read(), start));
                let rules = m.load_peak_rss_bytes >> 20;
                let needs = format!(
                    "active generation needs ~{rules} MiB, a scan with {} worker(s), files of up to {} bytes and the PHP analysis \
                     up to {need} MiB",
                    s.workers, s.max_body_size
                );
                checks.push(match b {
                    0 if need > target => check(
                        "memory_budget",
                        "warn",
                        format!(
                            "{needs}, more than the design target of {target} MiB, and no limit is set. If this server has the memory, set \
                             limits.memory_budget_mib = {need}; otherwise use fewer workers (scan.workers) or a smaller scan.max_body_size"
                        ),
                    ),
                    0 => check("memory_budget", "info", format!("{needs}; no memory limit is set (limits.memory_budget_mib = 0)")),
                    _ => check("memory_budget", if need > b { "fail" } else { "ok" }, format!("{needs}; budget {b} MiB")),
                });
            } else if b == 0 {
                checks.push(check("memory_budget", "info", "limits.memory_budget_mib = 0: no memory limit is set"));
            }
        }
        Err(e) => checks.push(undecided("configuration", "fail", e.to_string())),
    }
    for (name, dir) in [("signatures_dir", &p.signatures), ("db_dir", &p.db_dir), ("reports_dir", &p.reports), ("metrics_dir", &p.metrics)]
    {
        checks.push(dir_check(name, dir, stateful && name == "db_dir"));
    }
    if stateful {
        checks.extend(db_file_check(&p.db_file()));
    }
    let euid = rustix::process::geteuid().as_raw();
    checks.push(if euid == 0 {
        check("privilege", "ok", "running as root: full read coverage possible (read-only, report-only)")
    } else {
        check(
            "privilege",
            "info",
            "not root: files that this user cannot read are reported as incomplete; to scan them, run the scan with sudo",
        )
    });
    let b = imvscan::reporting::build_info();
    checks.push(check("build", "ok", format!("{} {} {} yara={}", b.engine_version, b.arch, b.libc, b.yara_mode)));
    checks.push(package_check(std::env::current_exe().ok().as_deref(), |f| Path::new(f).exists()));
    // Bounded like default `report health`: the full verification is `report health --full-verify`.
    let (more, _) = health_checks(p, Depth::Bounded);
    checks.extend(more);
    let first = before_first_scan(p, stateful);
    if first {
        expect_first_scan(p, &mut checks);
    }
    (checks, first)
}

pub fn doctor(p: &Paths, json_out: bool) -> i32 {
    let (checks, first) = doctor_checks(p);
    let o = overall(&checks);
    let state = match o {
        "fail" => "FAILURE",
        _ if first => "INITIALIZATION_REQUIRED",
        "warn" => "WARNING",
        _ => "READY",
    };
    let next = match state {
        "FAILURE" if rights_missing(&checks) => "a line marked FAIL names a missing permission. Probably: run the same command with sudo",
        "FAILURE" => "correct the lines marked FAIL, then run: imvscan doctor",
        "INITIALIZATION_REQUIRED" => "imvscan scan <directory>",
        "WARNING" => "read the lines marked WARN; scans work",
        _ => "imvscan scan <directory>",
    };
    let ver = verification(p, Depth::Bounded);
    if json_out {
        print_json(
            &json!({ "status": o, "state": state, "next_step": next, "completeness": completeness(&checks), "verification": ver, "checks": for_programs(&checks) }),
        );
    } else {
        print_checks(&checks);
        print_verification(&ver);
        print_completeness(&completeness(&checks));
        let more = match state {
            "INITIALIZATION_REQUIRED" if o == "warn" => {
                " (nothing is broken: the first scan has not run yet; read also the lines marked WARN)"
            }
            "INITIALIZATION_REQUIRED" => " (nothing is broken: the first scan has not run yet)",
            _ => "",
        };
        // The findings of a scan that ended early come first. For programs the check itself names them.
        let found = checks.iter().find_map(|c| c[LINES][1].as_str());
        let more = if found.is_some() { format!("{more}. Files with findings: read the lines marked ALERT") } else { more.to_string() };
        outln!("Doctor     : {}{more}", state.replace('_', " "));
        outln!("Next step  : {}", found.unwrap_or(next));
    }
    if o == "fail" { EXIT_CONFIG } else { 0 }
}

/// Whether no scan was ever recorded and the next one can work: the rules are active, or it makes them
/// active itself. Anything that was there before and is gone is not a first start: a generation without
/// activation, or scans in the counters, which are never pruned.
fn before_first_scan(p: &Paths, stateful: bool) -> bool {
    let f = p.db_file();
    let never = match (stateful, f.symlink_metadata()) {
        // Without the state nothing tells whether a scan ran; the rules do, if they are missing.
        (false, _) => !matches!(generation::current(p), Ok(Some(_))),
        (true, Err(e)) => e.kind() == std::io::ErrorKind::NotFound,
        (true, Ok(_)) => Db::open_read(&f).is_ok_and(|db| {
            let none = |n: &str, c: &BTreeMap<String, i64>| c.get(n).copied().unwrap_or(0) == 0;
            matches!(db.last_scan(false), Ok(None))
                && db.counters().is_ok_and(|c| ["scans_total", "scans_failed_total", "scans_interrupted_total"].iter().all(|n| none(n, &c)))
        }),
    };
    never
        && match generation::current(p) {
            Ok(Some(_)) => true,
            Ok(None) => {
                generation::list(p).is_ok_and(|l| l.is_empty())
                    && generation::first_scan_prepares(p, &imvscan::state::now()).unwrap_or(false)
            }
            Err(_) => false,
        }
}

/// What the first scan creates is expected to be missing before it: those checks become `info`. Each
/// condition is looked at again here, so no other finding of the same check is lowered.
fn expect_first_scan(p: &Paths, checks: &mut [Value]) {
    let absent = |d: &std::path::Path| matches!(d.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    for c in checks {
        let (name, level) = (c["check"].as_str().unwrap_or(""), c["level"].as_str().unwrap_or(""));
        let expected = match (name, level) {
            ("signature_generation", "fail") => matches!(generation::current(p), Ok(None)),
            ("signatures_dir", "warn") => absent(&p.signatures),
            ("db_dir", "warn") => absent(&p.db_dir),
            ("reports_dir", "warn") => absent(&p.reports),
            ("metrics_dir", "warn") => absent(&p.metrics),
            ("state_database", "warn") => absent(&p.db_file()),
            ("metrics_snapshot", "warn") => absent(&p.metrics.join("snapshot.json")),
            // Lowered only when no scan was ever recorded (`before_first_scan`).
            ("last_scan", "warn") => true,
            _ => false,
        };
        if expected {
            let rules = name == "signature_generation";
            c["level"] = json!("info");
            if rules {
                c["detail"] = json!("not prepared yet: the first scan prepares the included rules");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(result: &str, incomplete: Value, complete: bool) -> Value {
        json!({ "result": result, "complete": complete, "counts": { "files_incomplete": incomplete, "files_error": 0, "files_suspicious": 0 },
                "rule_coverage": { "rules_received": 5, "rules_active": 3, "rules_suppressed": 1 } })
    }

    /// The line follows the real state of the timer, and never lets it look as if it renewed the included rules.
    #[test]
    fn the_daily_update_is_shown_as_it_is() {
        for (timer, n, want) in [
            (None, 0, "Not part of this installation"),
            (Some(false), 1, "Off (imvscan-update.timer), for optional providers only"),
            (Some(true), 0, "On (imvscan-update.timer), but no optional provider is set up, so it does nothing"),
            (Some(true), 1, "On (imvscan-update.timer), for 1 optional provider"),
            (Some(true), 2, "On (imvscan-update.timer), for 2 optional providers"),
        ] {
            assert_eq!(daily_update_text(timer, n), format!("{want}. It does not renew the included rules"));
        }
    }

    /// ENG-04: nothing hides a failure, and what is not known is never ok.
    #[test]
    fn a_failure_is_never_hidden_and_an_unknown_level_is_never_ok() {
        let of = |levels: &[&str]| overall(&levels.iter().map(|l| check("x", l, "")).collect::<Vec<_>>());
        for other in ["ok", "info", "warn", "unknown", "incomplete", "not_tested", ""] {
            assert_eq!((of(&["fail", other]), of(&[other, "fail"])), ("fail", "fail"), "{other}");
            assert_eq!(of(&["ok", other]), if ["ok", "info"].contains(&other) { "ok" } else { "warn" }, "{other}");
        }
        // A level that is missing or no text.
        assert_eq!(overall(&[json!({ "check": "x" }), check("y", "ok", "")]), "warn");
        // What is switched off is said as info or ok: no worse state.
        assert_eq!(of(&["ok", "info"]), "ok");
        let alert = security_check("x", String::new(), Vec::new());
        assert_eq!(overall(&[alert.clone(), check("y", "ok", "")]), "ok");
        assert_eq!(overall(&[alert, check("y", "fail", "")]), "fail");
    }

    /// ENG-03: what could not be decided is a statement of its own, whatever the checks found, and leaves the four levels as they are.
    #[test]
    fn an_undecided_check_is_named_beside_a_failure() {
        let mut checks = vec![check("a", "ok", ""), check("b", "fail", "broken"), check("c", "warn", "")];
        assert_eq!(completeness(&checks), json!({ "complete": true, "undecided": [] }));
        checks.push(undecided("d", "info", "not readable"));
        assert_eq!(overall(&checks), "fail");
        assert_eq!(completeness(&checks), json!({ "complete": false, "undecided": [{ "check": "d", "reason": "not readable" }] }));
        assert_eq!(for_programs(&checks)[3], check("d", "info", "not readable"), "programs see one statement, not two");
        // A failure can be undecided too: the database that cannot be read hides what is in it.
        let failed = [undecided("state_database", "fail", "no permission")];
        assert_eq!((overall(&failed), completeness(&failed)["complete"].clone()), ("fail", json!(false)));
        let room = |limit| scanjob::MemoryRoom { limit, free: imvscan::platform::reading::Reading::Unlimited };
        let of = |limit| memory_room_check(&room(limit), 2 << 20).map(|c| completeness(&[c])["complete"].clone());
        use imvscan::platform::reading::Reading::{Error, Known, Unlimited};
        assert_eq!((of(Error), of(Known(1 << 20)), of(Unlimited)), (Some(json!(false)), Some(json!(true)), None));
    }

    #[test]
    fn a_kernel_without_waiting_times_is_named_with_the_way_to_switch_them_on() {
        assert_eq!(pressure_check(true)["level"], "ok");
        assert_eq!(neighbours_check(true)["level"], "ok");
        assert_eq!(neighbours_check(false)["level"], "info");
        assert!(workers_check(2, 2).is_none());
        let c = workers_check(8, 2).unwrap();
        assert!(c["level"] == "info" && c["detail"].as_str().is_some_and(|d| d.contains("is 8") && d.contains("only 2 CPU")), "{c}");
        let mounts = imvscan::platform::topology::parse_mountinfo(
            "30 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 30 0:50 / /srv/share rw - nfs4 host:/x rw\n41 30 8:2 / /srv/disk rw - xfs /dev/sdb rw\n",
        )
        .unwrap();
        let names = |roots: &[&str]| network_mounts_check(&roots.iter().map(Into::into).collect::<Vec<_>>(), &mounts);
        let c = names(&["/srv"]).unwrap();
        assert!(c["level"] == "info" && c["detail"].as_str().unwrap().starts_with("/srv/share: network file systems"), "{c}");
        for scanned_or_elsewhere in [&["/srv/share"][..], &["/srv", "/srv/share"], &["/", "/srv/share/site"], &["/var"], &[]] {
            assert!(names(scanned_or_elsewhere).is_none(), "{scanned_or_elsewhere:?}");
        }
        assert!(unseen_storage_check(&[]).is_none());
        let c = unseen_storage_check(&["/mnt/www".into()]).unwrap();
        assert!(c["level"] == "info" && c["detail"].as_str().is_some_and(|d| d.starts_with("/mnt/www: ")), "{c}");
        let c = pressure_check(false);
        assert_eq!(c["level"], "info");
        assert!(c["detail"].as_str().is_some_and(|d| d.contains("psi=1") && d.contains("half of its workers")), "{c}");
    }

    #[test]
    fn the_command_that_verifies_the_package_is_named_and_nothing_is_claimed() {
        let text = |exe: Option<&str>, there: &[&str]| {
            let c = package_check(exe.map(Path::new), |f| there.contains(&f));
            assert_eq!(c["level"], "info");
            c["detail"].as_str().unwrap().to_string()
        };
        let (exe, deb, rpm) = (Some("/usr/bin/imvscan"), "/var/lib/dpkg/info/imvscan.list", "/usr/lib/sysimage/rpm");
        for (there, command) in [
            (&[deb][..], "dpkg --verify imvscan"),
            (&[rpm], "rpm -V imvscan"),
            (&["/var/lib/rpm"], "rpm -V imvscan"),
            (&[deb, rpm], "dpkg --verify imvscan"),
        ] {
            let t = text(exe, there);
            assert!(t.starts_with("NOT TESTED: ") && t.ends_with(command), "{t}");
        }
        // A portable program beside an installed package, no package database, a program without a known path.
        for (exe, there) in [(Some("/opt/imvscan/imvscan"), &[deb, rpm][..]), (exe, &[]), (None, &[deb])] {
            assert!(text(exe, there).starts_with("NOT APPLICABLE: "));
        }
    }

    #[test]
    fn an_interrupted_or_unknown_report_is_never_complete() {
        // Interrupted before every file was reached: no file is incomplete, the scan is.
        let v = report("DETECTED", json!(0), false);
        assert_eq!(report_coverage(&v), FILE_COVERAGE_PARTIAL);
        assert!(report_verdict(&v).contains("coverage PARTIAL: interrupted"), "{}", report_verdict(&v));
        let v = report("DETECTED", Value::Null, true);
        assert_eq!(report_coverage(&v), FILE_COVERAGE_UNKNOWN);
        assert!(report_verdict(&v).contains("coverage UNKNOWN"), "{}", report_verdict(&v));
        let v = report("COMPLETE_NO_MATCH", Value::Null, true);
        assert!(report_verdict(&v).starts_with("NO MATCH, NOT PROVEN COMPLETE"), "{}", report_verdict(&v));
        let v = report("COMPLETE_NO_MATCH", json!(0), true);
        assert_eq!(report_verdict(&v), "NO MATCH — no rule matched, no file incomplete; 1 of 5 received rules NOT executed");
        // A report without the number of suspicious files says so, whatever the result is.
        for result in ["COMPLETE_NO_MATCH", "DETECTED", "INCOMPLETE"] {
            let mut v = report(result, json!(0), true);
            v["counts"]["files_suspicious"] = Value::Null;
            assert!(report_verdict(&v).contains("suspicious files not known"), "{}", report_verdict(&v));
        }
    }
}
