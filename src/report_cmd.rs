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
//! Report categories (owner P2 instruction; HLD-AMD-002 §7) and their single source:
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
//! `report health` is bounded by default (DEF-NTX-02): metadata checks only, no generation
//! source body is read and no database integrity scan runs; `--full-verify` adds both and the
//! output always states which verification ran.
//! Nothing is recomputed from the filesystem; an INCOMPLETE scan is never shown as clean.
//! Every command here is read-only: the state database is opened with `Db::open_read`
//! (no file is created or written) and `doctor` checks directories without writing.
//! A `running` record is shown as running only while its process is proven alive
//! (`state::job_liveness`); otherwise it is shown as stale or unverified.

use std::collections::BTreeMap;

use clap::Subcommand;
use serde_json::{Value, json};

use imvscan::generation;
use imvscan::platform::paths::Paths;
use imvscan::reporting::{EXIT_CONFIG, FILE_COVERAGE_COMPLETE, FILE_COVERAGE_PARTIAL, FILE_COVERAGE_UNKNOWN, file_coverage};
use imvscan::scanjob;
use imvscan::state::{Db, JobLiveness, ScanRow, job_liveness};

use imvscan::reporting::compare::{self, Comparison};
use imvscan::reporting::escape::field;
use imvscan::reporting::operator;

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
    /// The page is static and self-contained: no script and no remote resource. It holds the paths
    /// and SHA-256 of the detected files, so keep it as private as the report itself.
    Html {
        /// Scan id (default: the latest completed scan).
        scan_id: Option<String>,
        /// Write the page to this file atomically (mode 0640) instead of stdout.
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
    },
}

fn open_db(p: &Paths) -> Result<Db, String> {
    let f = p.db_file();
    if !f.exists() {
        return Err(format!("no state database at {} (no stateful scan has run in this mode)", f.display()));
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
        None => db.last_scan(true).map_err(|e| e.to_string())?.ok_or_else(|| "no completed scan recorded".to_string()),
    }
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

/// Verdict wording. The file coverage is a separate dimension and is always named with it:
/// incomplete coverage is never presented as clean, and a detection never hides it.
fn verdict(result: &str, coverage: &str, incomplete: Option<u64>) -> String {
    let files = match (coverage, incomplete) {
        (FILE_COVERAGE_COMPLETE, _) => "no file incomplete".to_string(),
        (FILE_COVERAGE_PARTIAL, Some(n)) if n > 0 => format!("coverage PARTIAL: {n} file(s) incomplete"),
        (FILE_COVERAGE_PARTIAL, _) => "coverage PARTIAL: interrupted before every file was reached".to_string(),
        _ => "coverage UNKNOWN: not recorded".to_string(),
    };
    match result {
        "DETECTED" => format!("DETECTED — at least one rule matched; {files}"),
        // With every file scanned, only a requested duplicate analysis leaves a result incomplete.
        "INCOMPLETE" if coverage == FILE_COVERAGE_COMPLETE => {
            "INCOMPLETE — every file was scanned and no rule matched, but the duplicate analysis is incomplete".to_string()
        }
        "INCOMPLETE" => "INCOMPLETE — some files were not fully scanned; this is NOT a clean result".to_string(),
        "COMPLETE_NO_MATCH" if coverage == FILE_COVERAGE_COMPLETE => format!("CLEAN — no rule matched, {files}"),
        "COMPLETE_NO_MATCH" => format!("NOT PROVEN CLEAN — no rule matched; {files}"),
        _ => "UNKNOWN".to_string(),
    }
}

fn row_verdict(r: &ScanRow) -> String {
    verdict(r.result.as_deref().unwrap_or(""), r.file_coverage(), r.files_incomplete.map(i64::unsigned_abs))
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
    let mut s = verdict(v["result"].as_str().unwrap_or(""), report_coverage(v), v["counts"]["files_incomplete"].as_u64());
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
        "Files      : discovered {}  scanned {}  incomplete {}  error {}  detected {}  cache reused {}",
        c["files_discovered"],
        c["files_scanned"],
        c["files_incomplete"],
        c["files_error"],
        c["files_detected"],
        c["files_cache_hit"]
    );
    outln!("Result     : {}  (exit {})", s["verdict"].as_str().unwrap_or(""), s["exit_code"]);
}

pub fn run(p: &Paths, cmd: &ReportCmd) -> i32 {
    match cmd {
        ReportCmd::Feeds { json } => return feeds(p, *json),
        ReportCmd::Health { json, full_verify } => return health(p, *json, if *full_verify { Depth::Full } else { Depth::Bounded }),
        _ => {}
    }
    let db = tryc!(open_db(p));
    match cmd {
        ReportCmd::List { limit, json } => {
            let rows = tryc!(db.scans_since(0).map_err(|e| e.to_string()));
            let rows: Vec<&ScanRow> = rows.iter().take(*limit).collect();
            if *json {
                print_json(&json!({ "scans": rows }));
            } else {
                outln!(
                    "{:<32} {:<20} {:<12} {:<18} {:>8} {:>8} {:>8}",
                    "SCAN",
                    "STARTED",
                    "STATUS",
                    "RESULT",
                    "FILES",
                    "DETECT",
                    "INCOMPL"
                );
                for r in rows {
                    outln!(
                        "{:<32} {:<20} {:<12} {:<18} {:>8} {:>8} {:>8}",
                        field(&r.id),
                        field(r.started_at.get(..19).unwrap_or(&r.started_at)),
                        field(shown_status(r)),
                        field(r.result.as_deref().unwrap_or("-")),
                        r.files_discovered.map(|v| v.to_string()).unwrap_or("-".into()),
                        r.files_detected.map(|v| v.to_string()).unwrap_or("-".into()),
                        r.files_incomplete.map(|v| v.to_string()).unwrap_or("-".into()),
                    );
                }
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
            if let Ok(Some(any)) = db.last_scan(false)
                && any.status != "complete"
            {
                errln!("imvscan: notice: the most recent scan job {} is {}; showing the latest completed scan", any.id, shown_status(&any));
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
                let mut text = operator::summary_text(&operator::Head::from_report(&v), &o, Some(&compared.line()));
                text.push('\n');
                text += &operator::groups_text(&operator::groups_of_report(&v));
                text += "DETAILS";
                outln!("{text}");
                print_summary(&s)
            }
            0
        }
        ReportCmd::Detections { scan_id, limit, json } => {
            let row = tryc!(row_for(&db, scan_id.as_deref()));
            let v = tryc!(load_report(p, &row));
            let det: Vec<Value> = v["files"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter(|f| f["findings"].as_array().is_some_and(|x| !x.is_empty()))
                        .map(|f| json!({ "path": f["path"], "sha256": f["sha256"], "size": f["size"], "owner": f["owner"], "modified_at": f["modified_at"], "coverage": f["coverage"], "findings": f["findings"] }))
                        .collect()
                })
                .unwrap_or_default();
            let out = json!({ "scan_id": v["scan_id"], "result": v["result"], "verdict": report_verdict(&v), "file_coverage": report_coverage(&v),
                              "files_detected": v["counts"]["files_detected"], "detections_by_provider": v["counts"]["detections_by_provider"],
                              "detection_groups": operator::groups_of_report(&v), "files": det });
            if *json {
                print_json(&out);
            } else {
                // The report's own file entries (they carry path_lossy for the human marker).
                let mut text = operator::groups_text(&operator::groups_of_report(&v));
                let rest = "use --limit 0 to show all, or --json";
                text += &operator::files_text(operator::detected(&v), det.len() as u64, *limit, rest);
                crate::output::text(&text);
                outln!("{} file(s) detected — {}", det.len(), out["verdict"].as_str().unwrap_or(""));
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
            let row = tryc!(row_for(&db, scan_id.as_deref()));
            let v = tryc!(load_report(p, &row));
            let page = imvscan::reporting::html::page(&v, &tryc!(comparison(p, &db, &row, &v)));
            match output {
                Some(o) => {
                    if let Err(e) = crate::write_report_file(o, &page) {
                        return crate::operational_failure(e);
                    }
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
                outln!("Coverage   : by coverage {}  by reason {}", c["by_coverage"], c["by_reason"]);
                for f in v["files"].as_array().into_iter().flatten().filter(|f| f["coverage"] != "COMPLETE") {
                    outln!(
                        "{:<10} {}  {}{}",
                        field(f["coverage"].as_str().unwrap_or("")),
                        field(f["path"].as_str().unwrap_or("")),
                        f["reasons"],
                        lossy_note(f)
                    );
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
        return config_error("no active signature generation");
    };
    let m = tryc!(generation::read_manifest(p, &id));
    let reg = imvscan::feeds::Registry::load(p).ok();
    let providers = reg.map(|r| r.status(p, &imvscan::state::now()[..10]));
    let out = json!({
        "generation": id, "created_at": m.created_at, "engine_version": m.engine_version,
        "program_version": env!("CARGO_PKG_VERSION"), "compiled_by_this_version": m.by_this_program(),
        "by_provider": m.coverage.get("by_provider"), "exclusions": m.coverage.get("exclusions"),
        "excluded_providers": m.excluded_providers, "global_exclusion_providers": m.global_exclusion_providers,
        "sources": m.sources.iter().map(|s| json!({ "provider": s.provider, "format": s.format, "path": s.path, "size": s.size, "sha256": s.sha256 })).collect::<Vec<_>>(),
        "load_peak_rss_bytes": m.load_peak_rss_bytes,
        "registry": providers,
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
    }
    0
}

/// One health check: ok / warn / fail with detail.
pub(crate) fn check(name: &str, level: &str, detail: impl Into<String>) -> Value {
    json!({ "check": name, "level": level, "category": "operational", "detail": detail.into() })
}

/// A security finding (level `alert`): reported next to, never folded into, operational health.
fn security_check(name: &str, detail: impl Into<String>) -> Value {
    json!({ "check": name, "level": "alert", "category": "security", "detail": detail.into() })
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
            check(name, "warn", format!("scan job {} is recorded as running, but it cannot be verified: {why}", row.id))
        }
    }
}

/// How much `report health` verifies in one run (DEF-NTX-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Depth {
    /// Default: bounded, metadata only. Its cost does not grow with the size of the rule
    /// set or of the state database: no generation source body is read and no database
    /// integrity scan runs.
    Bounded,
    /// `--full-verify`: additionally re-hashes every source of the active generation
    /// against its manifest (as `signatures verify`) and runs `PRAGMA quick_check`.
    Full,
}

/// What this run verified, stated explicitly so that a bounded run is never read as a
/// passed full verification.
fn verification(depth: Depth) -> Value {
    match depth {
        Depth::Bounded => json!({
            "mode": "bounded", "generation_digests_verified": false, "database_integrity_checked": false,
            "note": "bounded checks only (manifest, source presence/type/size/mtime, database opened read-only); generation \
                     source digests and database integrity were NOT verified in this run: use --full-verify",
        }),
        Depth::Full => json!({
            "mode": "full", "generation_digests_verified": true, "database_integrity_checked": true,
            "note": "full verification ran in this run: every source of the active generation re-hashed against its manifest \
                     and PRAGMA quick_check on the state database (see the check levels for the results)",
        }),
    }
}

fn print_verification(v: &Value) {
    outln!("Verify     : {} — {}", field(&v["mode"].as_str().unwrap_or("").to_uppercase()), field(v["note"].as_str().unwrap_or("")));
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
        Err(e) => check("paths_trust", "fail", e.to_string()),
    }
}

fn generation_check(p: &Paths, depth: Depth) -> Value {
    let id = match generation::current(p) {
        Ok(Some(id)) => id,
        Ok(None) => return check("signature_generation", "fail", "no active signature generation"),
        Err(e) => return check("signature_generation", "fail", e.to_string()),
    };
    // A scan refuses a rule set without an executable rule.
    match generation::read_manifest(p, &id) {
        Ok(m) if m.rules_active() == 0 => {
            return check("signature_generation", "fail", format!("{id}: no executable rule; every scan is refused"));
        }
        _ => {}
    }
    if depth == Depth::Full {
        return match generation::verify(p, &id) {
            Ok((_, m)) => check("signature_generation", "ok", format!("{id} verified: {} source digest(s) re-hashed", m.sources.len())),
            Err(e) => check("signature_generation", "fail", e.to_string()),
        };
    }
    match generation::check_metadata(p, &id) {
        Ok(m) if m.warnings.is_empty() => check(
            "signature_generation",
            "ok",
            format!(
                "{id}: manifest and {} source(s) present with their recorded sizes ({} bytes not read); \
                 digests NOT verified in this run (--full-verify)",
                m.sources, m.source_bytes
            ),
        ),
        Ok(m) => {
            check("signature_generation", "warn", format!("{id}: {}; run `imvscan report health --full-verify`", m.warnings.join("; ")))
        }
        Err(e) => check("signature_generation", "fail", e.to_string()),
    }
}

/// Signature compile/activation lock, read passively from the kernel lock table.
fn lock_check(p: &Paths) -> Value {
    match generation::compile_lock_held(p) {
        Ok(true) => check("signature_lock", "ok", "a signature compile or activation is in progress (signatures.lock held)"),
        Ok(false) => check("signature_lock", "ok", "no signature compile or activation in progress"),
        Err(e) => check("signature_lock", "ok", format!("lock state unknown: /proc/locks: {e}")),
    }
}

/// Health checks shared by `report health` and `doctor`, and the structured comparison of
/// incomplete reasons (`None` without a completed scan).
fn health_checks(p: &Paths, depth: Depth) -> (Vec<Value>, Option<Value>) {
    let mut out = vec![paths_trust_check(p)];
    let mut incomplete = None;
    let f = p.db_file();
    // Never create the database from a read-only command.
    let mig = imvscan::state::migrate::migration_state(&f);
    if !f.exists() {
        out.push(check("state_database", "warn", "no state database yet (no stateful scan has run)"));
    } else if matches!(mig.state, "MIGRATION_PENDING" | "MIGRATION_FAILED") {
        // Read-only: never migrates. The scan records of the old schema are not read.
        // A pending migration is done by the next writing command (WARN). A failed one blocks
        // scanning until its cause is fixed, so health must not look healthy (FAIL).
        let level = if mig.state == "MIGRATION_FAILED" { "fail" } else { "warn" };
        out.push(check("state_database", level, format!("{}; database checks skipped until it is migrated", migration_summary(&mig))));
    } else {
        // An at-rest database is read without locks: if a writer changed it meanwhile, read again.
        for attempt in 1..=3 {
            let mut part = Vec::new();
            let (unchanged, inc) = match Db::open_read(&f) {
                Ok(db) => {
                    let inc = db_checks(p, &db, depth, &mut part);
                    (db.unchanged(), inc)
                }
                Err(e) => {
                    part.push(check("state_database", "fail", e.to_string()));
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
    if let Some(n) =
        generation::current(p).ok().flatten().and_then(|id| generation::read_manifest(p, &id).ok()).and_then(|m| other_version(&m))
    {
        out.push(check("signature_generation_version", "info", n));
    }
    out.push(lock_check(p));
    let snap = p.metrics.join("snapshot.json");
    match std::fs::metadata(&snap).and_then(|m| m.modified()) {
        Ok(t) => {
            let age = std::time::SystemTime::now().duration_since(t).map(|d| d.as_secs()).unwrap_or(0);
            out.push(check("metrics_snapshot", if age > 2 * 86_400 { "warn" } else { "ok" }, format!("published {age} s ago")));
        }
        Err(_) => out.push(check("metrics_snapshot", "warn", "no metrics snapshot published")),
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
/// are `ok` (OD-EXIT-01). The exit code of the scans is unchanged by this.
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
        Err(e) => return (check("incomplete_reasons", "fail", e.to_string()), Value::Null),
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
fn db_checks(p: &Paths, db: &Db, depth: Depth, out: &mut Vec<Value>) -> Option<Value> {
    let v = imvscan::state::DB_SCHEMA_VERSION;
    match depth {
        Depth::Bounded => out.push(check(
            "state_database",
            "ok",
            format!("schema v{v}, opened read-only; integrity NOT checked in this run (--full-verify runs quick_check)"),
        )),
        Depth::Full => match db.quick_check() {
            Ok(r) if r == ["ok"] => out.push(check("state_database", "ok", format!("schema v{v}; quick_check ok"))),
            Ok(r) => out.push(check("state_database", "fail", r.join("; "))),
            Err(e) => out.push(check("state_database", "fail", e.to_string())),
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
                    // Incomplete coverage warns only when a reason is new or increased (OD-EXIT-01).
                    let inc_level = inc_chk["level"].as_str().unwrap_or("warn").to_string();
                    let at = c.completed_at.clone().unwrap_or_default();
                    match c.result.as_deref() {
                        Some("INCOMPLETE") if c.files_incomplete == Some(0) => out.push(check(
                            "last_completed_scan",
                            "info",
                            format!("{} completed {at} INCOMPLETE (no file incomplete; the duplicate analysis is incomplete)", c.id),
                        )),
                        Some("INCOMPLETE") => out.push(check(
                            "last_completed_scan",
                            &inc_level,
                            format!("{} completed {at} with INCOMPLETE coverage (not clean)", c.id),
                        )),
                        Some("DETECTED") => {
                            // The detections are a security finding, reported separately and never as an
                            // operational failure. Verdict and coverage are independent: a DETECTED scan
                            // with incomplete files says so.
                            match c.files_incomplete {
                                None => out.push(check(
                                    "last_completed_scan",
                                    "info",
                                    format!("{} completed {at} DETECTED (coverage UNKNOWN: incomplete files not recorded)", c.id),
                                )),
                                Some(0) => out.push(check(
                                    "last_completed_scan",
                                    "ok",
                                    format!("{} completed {at} DETECTED (no file incomplete)", c.id),
                                )),
                                Some(n) => out.push(check(
                                    "last_completed_scan",
                                    &inc_level,
                                    format!("{} completed {at} DETECTED (coverage PARTIAL: {n} files incomplete)", c.id),
                                )),
                            }
                            out.push(security_check(
                                "security_findings",
                                format!(
                                    "{} completed {at} with DETECTIONS in {} file(s): review `imvscan report detections`",
                                    c.id,
                                    c.files_detected.unwrap_or(0)
                                ),
                            ));
                        }
                        _ => out.push(check(
                            "last_completed_scan",
                            "ok",
                            format!("{} completed {at} clean (no rule matched, no file incomplete)", c.id),
                        )),
                    }
                    let age = c
                        .completed_at
                        .as_deref()
                        .and_then(imvscan::metrics::parse_rfc3339)
                        .map(|t| imvscan::state::jobs::unix_now().saturating_sub(t).max(0));
                    out.push(check(
                        "last_completed_scan_age",
                        "ok",
                        match age {
                            Some(s) => format!("{} completed {s} s ago", c.id),
                            None => format!("{}: completion time not recorded", c.id),
                        },
                    ));
                    out.push(inc_chk);
                    incomplete = Some(inc);
                    if let Some(nu) = not_unpacked_check(p, &c) {
                        out.push(nu);
                    }
                }
                None => out.push(check("last_completed_scan", "warn", "no completed scan recorded")),
            }
            // Earlier jobs still recorded as running (the most recent one is `last_scan`).
            match db.running_scans() {
                Ok(rows) => {
                    for r in rows.iter().filter(|r| r.id != last.id) {
                        out.push(running_check("running_job", r));
                    }
                }
                Err(e) => out.push(check("running_job", "fail", e.to_string())),
            }
        }
        (Ok(None), _) => out.push(check("last_scan", "warn", "no scan recorded")),
        (Err(e), _) | (_, Err(e)) => out.push(check("last_scan", "fail", e.to_string())),
    }
    if let Ok(c) = db.counters() {
        let n = c.get("scans_interrupted_total").copied().unwrap_or(0);
        if n > 0 {
            out.push(check("interrupted_scans", "warn", format!("{n} scan job(s) interrupted in total")));
        }
        let n = c.get("scans_failed_total").copied().unwrap_or(0);
        if n > 0 {
            out.push(check("failed_scans", "warn", format!("{n} scan job(s) failed in total")));
        }
    }
    incomplete
}

fn print_checks(checks: &[Value]) {
    for c in checks {
        outln!(
            "[{:<5}] {:<24} {}",
            field(&c["level"].as_str().unwrap_or("").to_uppercase()),
            field(c["check"].as_str().unwrap_or("")),
            field(c["detail"].as_str().unwrap_or(""))
        );
    }
}

/// Operational status only: security findings never change it (see `security_status`).
fn overall(checks: &[Value]) -> &'static str {
    let checks: Vec<&Value> = checks.iter().filter(|c| c["category"] != "security").collect();
    if checks.iter().any(|c| c["level"] == "fail") {
        "fail"
    } else if checks.iter().any(|c| c["level"] == "warn") {
        "warn"
    } else {
        "ok"
    }
}

fn health(p: &Paths, json_out: bool, depth: Depth) -> i32 {
    let mut checks = vec![match imvscan::config::Loaded::load(p, &Default::default()) {
        Ok(l) if !l.warnings.is_empty() => check("configuration", "warn", l.warnings.join("; ")),
        Ok(l) => check("configuration", "ok", format!("schema v{}", l.schema_version)),
        Err(e) => check("configuration", "fail", e.to_string()),
    }];
    let (more, incomplete) = health_checks(p, depth);
    checks.extend(more);
    let o = overall(&checks);
    let sec = if checks.iter().any(|c| c["category"] == "security") { "findings" } else { "none" };
    let ver = verification(depth);
    let partial = incomplete.as_ref().and_then(|i| i["files_incomplete"].as_i64()).unwrap_or(0);
    if json_out {
        let mig = imvscan::state::migrate::migration_state(&p.db_file());
        let mut v = json!({ "status": o, "security_status": sec, "verification": ver, "migration": mig, "checks": checks });
        if let Some(i) = incomplete.filter(|i| !i.is_null()) {
            v["incomplete"] = i;
        }
        print_json(&v);
    } else {
        print_checks(&checks);
        print_verification(&ver);
        outln!("Health     : {}  (operational)", o.to_uppercase());
        outln!(
            "Security   : {}{}",
            if sec == "findings" {
                "FINDINGS — detections reported (not a service failure)"
            } else {
                "no findings in the latest completed scan"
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
                   "clean": by_result("COMPLETE_NO_MATCH"), "detected": by_result("DETECTED"), "incomplete": by_result("INCOMPLETE") },
        // Operational outcome of the jobs (did the scanner work?) …
        "jobs": { "completed": done.len(),
                  "interrupted": rows.iter().filter(|r| r.status == "interrupted").count(),
                  "failed": rows.iter().filter(|r| r.status == "failed").count(),
                  "running": rows.iter().filter(|r| r.status == "running").count() },
        // … versus the security result of the completed ones (what did it find?).
        "security_results": { "clean": by_result("COMPLETE_NO_MATCH"), "detected": by_result("DETECTED"),
                              "incomplete": by_result("INCOMPLETE") },
        // File coverage of the completed scans, independent of the result: a scan with
        // detections and incomplete files counts as partial here.
        "file_coverage": { "complete": by_coverage(FILE_COVERAGE_COMPLETE), "partial": by_coverage(FILE_COVERAGE_PARTIAL),
                           "unknown": by_coverage(FILE_COVERAGE_UNKNOWN) },
        "files": { "discovered": discovered, "cache_hit": sum(|r| r.files_cache_hit), "hash_reevaluated": sum(|r| r.files_hash_reevaluated),
                   "incomplete": sum(|r| r.files_incomplete), "detected": sum(|r| r.files_detected),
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
            "Results    : clean {}  detected {}  incomplete {}  (security; detections are findings, not failures)",
            r["clean"],
            r["detected"],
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
            "Files      : discovered {}  cache reused {} ({:.1}%)  incomplete {}  detected {}",
            f["discovered"],
            f["cache_hit"],
            f["cache_hit_ratio"].as_f64().unwrap_or(0.0) * 100.0,
            f["incomplete"],
            f["detected"]
        );
        outln!("Wall time  : p50 {} ms  p95 {} ms  max {} ms", out["wall_ms"]["p50"], out["wall_ms"]["p95"], out["wall_ms"]["max"]);
    }
    0
}

pub fn status(p: &Paths, json_out: bool) -> i32 {
    let cur = generation::current(p).ok().flatten();
    let f = p.db_file();
    let db = if f.exists() { Db::open_read(&f).ok() } else { None };
    let mig = imvscan::state::migrate::migration_state(&f);
    let last = db.as_ref().and_then(|d| d.last_scan(false).ok().flatten());
    let last_complete = db.as_ref().and_then(|d| d.last_scan(true).ok().flatten());
    let out = json!({
        "mode": p.mode,
        "version": imvscan::reporting::build_info().engine_version,
        "active_generation": cur,
        "state_database": if db.is_some() { json!(f) } else { Value::Null },
        "migration": mig,
        "last_scan": last.as_ref().map(|r| json!({ "id": r.id, "status": shown_status(r), "result": r.result, "started_at": r.started_at })),
        "last_completed_scan": last_complete.as_ref().map(|r| json!({ "id": r.id, "result": r.result,
            "verdict": row_verdict(r), "file_coverage": r.file_coverage(), "completed_at": r.completed_at })),
        "metrics_dir": p.metrics,
    });
    if json_out {
        print_json(&out);
    } else {
        outln!("Mode       : {}", out["mode"].as_str().unwrap_or(""));
        outln!("Generation : {}", field(cur.as_deref().unwrap_or("(none active)")));
        if !matches!(mig.state, "CURRENT" | "NO_DATABASE") {
            outln!("Database   : {}", field(&migration_summary(&mig)));
        }
        match &last {
            Some(r) => outln!("Last scan  : {} {} {}", field(&r.id), field(shown_status(r)), field(r.result.as_deref().unwrap_or(""))),
            None => outln!("Last scan  : (none recorded)"),
        }
        if let Some(r) = &last_complete {
            outln!("Last result: {}  at {}", row_verdict(r), field(r.completed_at.as_deref().unwrap_or("")));
        }
    }
    0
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
        Err(e) => check(name, "fail", format!("{d}: {e}")),
    }
}

/// The files of the state database as a writing command checks them before it opens them: one that
/// this user cannot write stops every scan.
fn db_file_check(db: &std::path::Path) -> Option<Value> {
    imvscan::state::unwritable(db).map(|e| check("state_database_access", "fail", format!("{e}; every scan fails")))
}

/// The configured scan roots, which a scan without paths uses.
fn roots_check(cfg: &imvscan::config::Config) -> Value {
    let roots: Vec<std::path::PathBuf> = cfg.scan.roots.iter().map(Into::into).collect();
    if roots.is_empty() {
        return check("scan_roots", "info", "scan.roots is empty: `imvscan scan` needs paths on the command line");
    }
    match scanjob::refuse_pseudo_roots(&scanjob::resolve_roots(&roots).0) {
        Ok(()) => check("scan_roots", "ok", format!("{} configured", roots.len())),
        Err(e) => check("scan_roots", "fail", format!("a scan without paths is refused: {e}")),
    }
}

/// `doctor`: strictly read-only (nothing is created or written, including the state database).
pub fn doctor(p: &Paths, json_out: bool) -> i32 {
    let mut checks = Vec::new();
    let mut stateful = true;
    match imvscan::config::Loaded::load(p, &Default::default()) {
        Ok(l) => {
            stateful = l.config.state.enabled;
            checks.push(roots_check(&l.config));
            if let Err(e) = scanjob::check_settings(&l.config) {
                checks.push(check("scan_settings", "fail", e.to_string()));
            }
            let files = if l.files.is_empty() { "defaults only".into() } else { l.files.join(", ") };
            checks.push(if l.warnings.is_empty() {
                check("configuration", "ok", format!("schema v{}; files: {files}", l.schema_version))
            } else {
                check("configuration", "warn", format!("{}; files: {files}", l.warnings.join("; ")))
            });
            let b = l.config.limits.memory_budget_mib;
            if b == 0 {
                checks.push(check("memory_budget", "warn", "limits.memory_budget_mib = 0 (no budget enforced)"));
            } else if let Some(m) = generation::current(p).ok().flatten().and_then(|id| generation::read_manifest(p, &id).ok()) {
                let need = m.load_peak_rss_bytes / (1024 * 1024);
                checks.push(check(
                    "memory_budget",
                    if need > b { "fail" } else { "ok" },
                    format!("active generation needs ~{need} MiB; budget {b} MiB"),
                ));
            }
        }
        Err(e) => checks.push(check("configuration", "fail", e.to_string())),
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
            "warn",
            "unprivileged: unreadable files are reported INCOMPLETE (never clean); system scans need the read-only capability unit (P4)",
        )
    });
    let b = imvscan::reporting::build_info();
    checks.push(check("build", "ok", format!("{} {} {} yara={}", b.engine_version, b.arch, b.libc, b.yara_mode)));
    // Bounded like default `report health`: the full verification is `report health --full-verify`.
    let (more, _) = health_checks(p, Depth::Bounded);
    checks.extend(more);
    let o = overall(&checks);
    let ver = verification(Depth::Bounded);
    if json_out {
        print_json(&json!({ "status": o, "verification": ver, "checks": checks }));
    } else {
        print_checks(&checks);
        print_verification(&ver);
        outln!("Doctor     : {}", o.to_uppercase());
    }
    if o == "fail" { EXIT_CONFIG } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(result: &str, incomplete: Value, complete: bool) -> Value {
        json!({ "result": result, "complete": complete, "counts": { "files_incomplete": incomplete, "files_error": 0 },
                "rule_coverage": { "rules_received": 5, "rules_active": 3, "rules_suppressed": 1 } })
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
        assert!(!report_verdict(&v).starts_with("CLEAN"), "{}", report_verdict(&v));
        let v = report("COMPLETE_NO_MATCH", json!(0), true);
        assert_eq!(report_verdict(&v), "CLEAN — no rule matched, no file incomplete; 1 of 5 received rules NOT executed");
    }
}
