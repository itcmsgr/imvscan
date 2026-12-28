// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Single Metrics Authority: registry, consistent snapshot from canonical records, ordered atomic publication, format validators
// Implements: ADR-045, ADR-046
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — metrics registry and serializer implementation and tests
// Assisted-by: Claude Code (Anthropic) — snapshot ordering, outcome metrics and OpenMetrics validator implementation
// Assisted-by: ChatGPT (OpenAI) — single-producer metrics architecture and OpenMetrics design
// Assisted-by: Claude Code (Anthropic) — per-reason incomplete and not-unpacked metric families
// Assisted-by: Claude Code (Anthropic) — state migration pending and failed gauges
// Assisted-by: Claude Code (Anthropic) — last-complete-scan gauges independent of the verdict
// =============================================================================
//! Single Metrics Authority (ADR-045).
//!
//! * One registry (`REGISTRY`) declares every published family: name, type, unit,
//!   HELP, allowed labels and the authoritative record it derives from.
//! * One snapshot is built from canonical records only: the state database
//!   (cumulative counters table, scan records) and the active generation manifest.
//!   No collector re-scans files or recomputes statistics another way.
//! * Serializations of that one snapshot: Prometheus text (`imvscan.prom`, for the
//!   node_exporter textfile collector; no sample timestamps — times are gauge
//!   values), OpenMetrics (on demand, `# EOF` terminated) and JSON (`snapshot.json`).
//! * Published atomically by the process that committed the underlying record
//!   (scan completion or failure, compile/activation, database check). No daemon, no HTTP.
//! * Publication never moves backwards: every snapshot carries the database
//!   `state_seq` it was read at (one read transaction). `publish` takes `metrics/.lock`
//!   only around the compare-and-write; a snapshot older than the published one is
//!   skipped and the skip is recorded in `metrics/.publish-state.json`.
//! * Labels are bounded: `provider` (registry ids), `result`, `outcome` and `reason`
//!   (fixed sets; `reason` = `model::INCOMPLETE_REASONS`) only. Never paths, hashes, scan ids, rule names or customer data.
//! * Security results (`imvscan_scans_completed_total{result}`) are separate from
//!   operational outcomes (`imvscan_scan_jobs_total{outcome}`): a completed scan with
//!   detections is a security finding, never a job failure.
//! * Counters come from the monotonic `counters` table (ADR-046): they persist across
//!   process runs and are unaffected by retention; they reset only if the database is
//!   re-initialised.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::platform::paths::Paths;
use crate::state::Db;

pub const METRICS_SCHEMA_VERSION: u32 = 2;

/// Bounded label values (format check and tests).
pub const RESULT_VALUES: &[&str] = &["clean", "detected", "suspicious", "test_file", "incomplete"];
pub const OUTCOME_VALUES: &[&str] = &["completed", "interrupted", "failed"];
/// Incomplete reasons (label `reason`): the fixed set of the scan report.
pub const REASON_VALUES: &[&str] = crate::model::INCOMPLETE_REASONS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Counter,
    Gauge,
}

#[derive(Debug, Clone, Serialize)]
pub struct Def {
    pub name: &'static str,
    pub kind: Kind,
    /// OpenMetrics unit (`seconds`, `bytes`) or "" — must be the name's suffix.
    pub unit: &'static str,
    pub help: &'static str,
    pub labels: &'static [&'static str],
    /// Authoritative record the value is derived from.
    pub source: &'static str,
}

const fn d(
    name: &'static str,
    kind: Kind,
    unit: &'static str,
    labels: &'static [&'static str],
    source: &'static str,
    help: &'static str,
) -> Def {
    Def { name, kind, unit, help, labels, source }
}

use Kind::{Counter, Gauge};

/// Published families (implemented capabilities only): a family that
/// is only planned is not listed.
pub const REGISTRY: &[Def] = &[
    d(
        "imvscan_scans_completed_total",
        Counter,
        "",
        &["result"],
        "counters",
        "Scan jobs that completed, by security result (clean: no malware rule matched, nothing suspicious, no file incomplete; detected; suspicious: no malware rule matched, strong finding of the PHP analysis; test_file: only the EICAR test file was found; incomplete). A finding is not a failure.",
    ),
    d(
        "imvscan_scan_jobs_total",
        Counter,
        "",
        &["outcome"],
        "counters",
        "Scan jobs that ended, by operational outcome (completed, interrupted, failed); independent of the security result.",
    ),
    d(
        "imvscan_scans_interrupted_total",
        Counter,
        "",
        &[],
        "counters",
        "Scan jobs that ended before every file was reached: stopped by a signal such as Ctrl-C, ended by the time limit, killed or lost with the power; same value as imvscan_scan_jobs_total with outcome interrupted.",
    ),
    d(
        "imvscan_interrupted_detections_total",
        Counter,
        "",
        &[],
        "counters",
        "Files with findings that were saved by scans which then ended without a report (killed, power loss, failed). Not part of imvscan_files_detected_total.",
    ),
    d("imvscan_files_scanned_total", Counter, "", &[], "counters", "Files evaluated by completed scans (fresh or from cache)."),
    d("imvscan_files_cache_hit_total", Counter, "", &[], "counters", "Files whose cached result was reused without reading them."),
    d(
        "imvscan_files_hash_reevaluated_total",
        Counter,
        "",
        &[],
        "counters",
        "Cached files whose hash rules were re-evaluated from stored digests.",
    ),
    d("imvscan_files_incomplete_total", Counter, "", &[], "counters", "Files with incomplete coverage in completed scans."),
    d(
        "imvscan_files_incomplete_by_reason_total",
        Counter,
        "",
        &["reason"],
        "counters",
        "Incomplete files in completed scans, by reason (fixed set); a file with several reasons counts under each.",
    ),
    d(
        "imvscan_files_not_unpacked_total",
        Counter,
        "",
        &[],
        "counters",
        "Containers whose members were not unpacked in completed scans (outer bytes scanned; not incomplete).",
    ),
    d("imvscan_files_detected_total", Counter, "", &[], "counters", "Files with at least one detection in completed scans."),
    d(
        "imvscan_test_files_total",
        Counter,
        "",
        &[],
        "counters",
        "EICAR test files found by completed scans. Harmless; never part of the detected files, the findings or a provider.",
    ),
    d(
        "imvscan_files_suspicious_total",
        Counter,
        "",
        &[],
        "counters",
        "Files with a strong finding of the PHP analysis and no rule match in completed scans; never part of the detected files. Scans without the analysis add nothing.",
    ),
    d(
        "imvscan_files_other_findings_total",
        Counter,
        "",
        &[],
        "counters",
        "Files with findings that are not malware (rules for possibly unwanted programs, vulnerable versions or spam) in completed scans. A file can also be a detected or suspicious one.",
    ),
    d("imvscan_findings_total", Counter, "", &[], "counters", "Rule matches reported by completed scans."),
    d("imvscan_read_bytes_total", Counter, "bytes", &[], "counters", "Bytes read from disk by completed scans."),
    d(
        "imvscan_last_scan_timestamp_seconds",
        Gauge,
        "seconds",
        &[],
        "scans",
        "Completion time of the most recent completed scan (Unix time). Absent when it is not known.",
    ),
    d(
        "imvscan_last_successful_scan_timestamp_seconds",
        Gauge,
        "seconds",
        &[],
        "scans",
        "Completion time of the most recent completed scan with complete file coverage: no file incomplete, whatever was found (Unix time).",
    ),
    d(
        "imvscan_last_scan_complete",
        Gauge,
        "",
        &[],
        "scans",
        "1 if the most recent finished scan job completed with complete coverage (no file incomplete, whatever was found), 0 otherwise (incomplete files, interrupted or failed).",
    ),
    d(
        "imvscan_last_scan_job_failed",
        Gauge,
        "",
        &[],
        "scans",
        "1 if the most recent finished scan job failed (configuration or internal error after it began), 0 otherwise.",
    ),
    d(
        "imvscan_last_scan_duration_seconds",
        Gauge,
        "seconds",
        &[],
        "scans",
        "Wall time of the most recent completed scan. Absent when it is not known.",
    ),
    d("imvscan_last_scan_peak_memory_bytes", Gauge, "bytes", &[], "scans", "Peak RSS of the most recent completed scan."),
    d("imvscan_last_scan_files_discovered", Gauge, "", &[], "scans", "Files discovered by the most recent completed scan."),
    d("imvscan_last_scan_files_cache_hit", Gauge, "", &[], "scans", "Cached results reused by the most recent completed scan."),
    d("imvscan_last_scan_files_incomplete", Gauge, "", &[], "scans", "Files with incomplete coverage in the most recent completed scan."),
    d(
        "imvscan_last_scan_files_incomplete_by_reason",
        Gauge,
        "",
        &["reason"],
        "scans",
        "Incomplete files in the most recent completed scan, by reason (fixed set).",
    ),
    d(
        "imvscan_last_scan_files_not_unpacked",
        Gauge,
        "",
        &[],
        "scans",
        "Containers not unpacked in the most recent completed scan (outer bytes scanned; not incomplete).",
    ),
    d(
        "imvscan_last_scan_incomplete_increase",
        Gauge,
        "",
        &["reason"],
        "scans",
        "Incomplete files with this reason in the most recent completed scan above the previous comparable scan (same roots and scan policy): 0 when stable or lower, and 0 when there is no comparable earlier scan (NO_BASELINE, see imvscan_last_scan_incomplete_baseline).",
    ),
    d(
        "imvscan_last_scan_incomplete_baseline",
        Gauge,
        "",
        &[],
        "scans",
        "1 if the most recent completed scan has a previous comparable scan (same roots and scan policy) to compare incomplete reasons with, 0 otherwise (NO_BASELINE: first scan of these roots, or the scan policy changed).",
    ),
    d(
        "imvscan_last_scan_files_detected",
        Gauge,
        "",
        &[],
        "scans",
        "Files with detections in the most recent completed scan, or in a scan that ended early if that found more and no later scan has covered its start paths.",
    ),
    d(
        "imvscan_last_scan_test_files",
        Gauge,
        "",
        &[],
        "scans",
        "EICAR test files in the most recent completed scan (harmless, not detected files). Absent for a record of an older version.",
    ),
    d(
        "imvscan_last_scan_files_suspicious",
        Gauge,
        "",
        &[],
        "scans",
        "Files with a strong finding of the PHP analysis and no rule match in the most recent completed scan, or in a scan that ended early if that found more and no later scan has covered its start paths. Absent when the number is not known (analysis off, or a record of an older version).",
    ),
    d(
        "imvscan_last_scan_files_other_findings",
        Gauge,
        "",
        &[],
        "scans",
        "Files with findings that are not malware in the most recent completed scan. Absent when the number is not known (a record of an older version).",
    ),
    d("imvscan_last_scan_read_bytes", Gauge, "bytes", &[], "scans", "Bytes read by the most recent completed scan."),
    d(
        "imvscan_signatures_active",
        Gauge,
        "",
        &["provider"],
        "generation manifest",
        "Active (executable, not suppressed) rules in the active generation.",
    ),
    d(
        "imvscan_signatures_unsupported",
        Gauge,
        "",
        &["provider"],
        "generation manifest",
        "Rules received but not executable (unsupported semantics).",
    ),
    d("imvscan_signatures_suppressed", Gauge, "", &["provider"], "generation manifest", "Valid rules suppressed by exclusion lists."),
    d(
        "imvscan_signatures_generation_timestamp_seconds",
        Gauge,
        "seconds",
        &[],
        "generation manifest",
        "Creation time of the active generation (Unix time). Absent when it is not known.",
    ),
    d(
        "imvscan_signatures_generation_load_memory_bytes",
        Gauge,
        "bytes",
        &[],
        "generation manifest",
        "Measured peak RSS when the active generation was compiled.",
    ),
    d(
        "imvscan_state_migration_pending",
        Gauge,
        "",
        &[],
        "state database",
        "1 if the state database has an older schema that is not migrated yet (MIGRATION_PENDING or MIGRATION_FAILED): \
         it is migrated by the next writing command or `imvscan db migrate`; 0 otherwise.",
    ),
    d(
        "imvscan_state_migration_failed",
        Gauge,
        "",
        &[],
        "state database (migration status file)",
        "1 if the last schema migration of the state database failed and was rolled back (MIGRATION_FAILED; the status \
         file and `report health` name the reason and the backup), 0 otherwise.",
    ),
    d(
        "imvscan_database_integrity_ok",
        Gauge,
        "",
        &[],
        "audit (db_check)",
        "1 if the last recorded database integrity check (`db check --record`) passed, 0 if it failed.",
    ),
    d(
        "imvscan_state_database_created_timestamp_seconds",
        Gauge,
        "seconds",
        &[],
        "meta (state database)",
        "Initialisation time of the state database; a change means every counter was reset.",
    ),
    d(
        "imvscan_metrics_snapshot_timestamp_seconds",
        Gauge,
        "seconds",
        &[],
        "snapshot",
        "Time this snapshot was published (detect stale exports). Absent when it is not known.",
    ),
];

#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Family {
    #[serde(flatten)]
    pub def: Def,
    pub samples: Vec<Sample>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub generated_at: String,
    /// Database `state_seq` the snapshot was read at (0 without a state database).
    pub state_sequence: i64,
    /// Identity of the database the sequence belongs to: (`created_unix`, `instance`) from
    /// `meta`; (0, 0) without a state database. A re-initialised database starts a new epoch.
    pub state_epoch: (i64, i64),
    pub families: Vec<Family>,
}

fn def(name: &str) -> &'static Def {
    REGISTRY.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("metric {name} not in registry"))
}

/// `YYYY-MM-DDTHH:MM:SS[.fff]Z` → Unix seconds.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || !s.ends_with('Z') {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, dd, hh, mm, ss) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + dd - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

pub struct Builder {
    fams: BTreeMap<&'static str, Vec<Sample>>,
}

impl Builder {
    fn put(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        let d = def(name);
        debug_assert!(labels.iter().all(|(k, _)| d.labels.contains(k)), "label not declared for {name}");
        self.fams
            .entry(d.name)
            .or_default()
            .push(Sample { labels: labels.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), value });
    }
}

impl Builder {
    /// A point in time or a duration that is not known has no sample: 0 would be read as 1970, or as "took no time".
    fn put_known(&mut self, name: &str, value: Option<f64>) {
        if let Some(v) = value {
            self.put(name, &[], v);
        }
    }
}

/// Build the snapshot from canonical records. `db` = None when state is disabled
/// (only generation metrics are published then).
pub fn build(paths: &Paths, db: Option<&Db>, now: &str) -> Snapshot {
    let mut b = Builder { fams: BTreeMap::new() };
    let (mut seq, mut epoch) = (0, (0, 0));
    if let Some(db) = db {
        // One read transaction: every value and the sequence describe the same committed state.
        if let Ok((s, e)) = db.read_consistent(|db| build_db(&mut b, db)) {
            (seq, epoch) = (s, e);
        }
    }
    // Without a readable current-schema database: is a migration pending or failed? (read-only)
    let mig = if db.is_some() { "CURRENT" } else { crate::state::migrate::migration_state(&paths.db_file()).state };
    if matches!(mig, "CURRENT" | "MIGRATION_PENDING" | "MIGRATION_FAILED") {
        b.put("imvscan_state_migration_pending", &[], if mig == "CURRENT" { 0.0 } else { 1.0 });
        b.put("imvscan_state_migration_failed", &[], if mig == "MIGRATION_FAILED" { 1.0 } else { 0.0 });
    }
    build_generation(&mut b, paths);
    b.put_known("imvscan_metrics_snapshot_timestamp_seconds", parse_rfc3339(now).map(|t| t as f64));
    let families = REGISTRY.iter().filter_map(|d| b.fams.remove(d.name).map(|samples| Family { def: d.clone(), samples })).collect();
    Snapshot { schema_version: METRICS_SCHEMA_VERSION, generated_at: now.to_string(), state_sequence: seq, state_epoch: epoch, families }
}

/// Database-derived families; returns the state sequence and epoch read in the same transaction.
fn build_db(b: &mut Builder, db: &Db) -> (i64, (i64, i64)) {
    {
        if let Ok(c) = db.counters() {
            let g = |k: &str| *c.get(k).unwrap_or(&0) as f64;
            for (label, key) in [
                ("clean", "scans_clean_total"),
                ("detected", "scans_detected_total"),
                ("test_file", "scans_test_file_total"),
                ("suspicious", "scans_suspicious_total"),
                ("incomplete", "scans_incomplete_total"),
            ] {
                b.put("imvscan_scans_completed_total", &[("result", label)], g(key));
            }
            b.put("imvscan_scans_interrupted_total", &[], g("scans_interrupted_total"));
            b.put("imvscan_interrupted_detections_total", &[], g(crate::state::stream::SAVED_COUNTER));
            b.put("imvscan_files_scanned_total", &[], g("files_scanned_total"));
            b.put("imvscan_files_cache_hit_total", &[], g("files_cache_hit_total"));
            b.put("imvscan_files_hash_reevaluated_total", &[], g("files_hash_reevaluated_total"));
            b.put("imvscan_files_incomplete_total", &[], g("files_incomplete_total"));
            for reason in REASON_VALUES {
                b.put(
                    "imvscan_files_incomplete_by_reason_total",
                    &[("reason", *reason)],
                    g(&crate::state::jobs::incomplete_reason_counter(reason)),
                );
            }
            b.put("imvscan_files_not_unpacked_total", &[], g("files_not_unpacked_total"));
            b.put("imvscan_files_detected_total", &[], g("files_detected_total"));
            b.put("imvscan_test_files_total", &[], g("files_test_total"));
            b.put("imvscan_files_suspicious_total", &[], g("files_suspicious_total"));
            b.put("imvscan_files_other_findings_total", &[], g("files_other_findings_total"));
            b.put("imvscan_findings_total", &[], g("findings_total"));
            b.put("imvscan_read_bytes_total", &[], g("bytes_read_total"));
            for (label, key) in [("completed", "scans_total"), ("interrupted", "scans_interrupted_total"), ("failed", "scans_failed_total")]
            {
                b.put("imvscan_scan_jobs_total", &[("outcome", label)], g(key));
            }
        }
        if let Ok(Some(last)) = db.last_finished_scan() {
            // Verdict and coverage are independent: a DETECTED scan with incomplete files is
            // not complete coverage.
            let ok = last.file_coverage() == crate::reporting::FILE_COVERAGE_COMPLETE;
            b.put("imvscan_last_scan_complete", &[], if ok { 1.0 } else { 0.0 });
            b.put("imvscan_last_scan_job_failed", &[], if last.status == "failed" { 1.0 } else { 0.0 });
        }
        // What a scan that ended early found counts until a later scan has looked at the same paths again.
        // If that cannot be read, a number above 0 is still true, but 0 is not known and has no sample.
        let early = db.uncovered_findings();
        let shown = |n: i64| n > 0 || early.is_ok();
        let early = early.as_deref().unwrap_or_default();
        let most = |f: fn(&crate::state::early::Uncovered) -> i64| early.iter().map(f).max().unwrap_or(0);
        let (detected, suspicious) = (most(|u| u.detected), most(|u| u.suspicious));
        let done = db.last_scan(true).ok().flatten();
        if done.is_some() || detected > 0 {
            let n = done.as_ref().and_then(|s| s.files_detected).unwrap_or(0);
            if shown(n.max(detected)) {
                b.put("imvscan_last_scan_files_detected", &[], n.max(detected) as f64);
            }
        }
        match done.as_ref().and_then(|s| s.files_suspicious) {
            Some(n) if !shown(n.max(suspicious)) => {}
            Some(n) => b.put("imvscan_last_scan_files_suspicious", &[], n.max(suspicious) as f64),
            None if suspicious > 0 => b.put("imvscan_last_scan_files_suspicious", &[], suspicious as f64),
            None => {}
        }
        if let Some(s) = done {
            b.put_known("imvscan_last_scan_timestamp_seconds", s.completed_at.as_deref().and_then(parse_rfc3339).map(|t| t as f64));
            b.put_known("imvscan_last_scan_duration_seconds", s.wall_ms.map(|ms| ms as f64 / 1000.0));
            if let Some(p) = s.peak_rss_bytes {
                b.put("imvscan_last_scan_peak_memory_bytes", &[], p as f64);
            }
            b.put("imvscan_last_scan_files_discovered", &[], s.files_discovered.unwrap_or(0) as f64);
            b.put("imvscan_last_scan_files_cache_hit", &[], s.files_cache_hit.unwrap_or(0) as f64);
            b.put("imvscan_last_scan_files_incomplete", &[], s.files_incomplete.unwrap_or(0) as f64);
            if let Some(n) = s.files_test {
                b.put("imvscan_last_scan_test_files", &[], n as f64);
            }
            if let Some(n) = s.files_other_findings {
                b.put("imvscan_last_scan_files_other_findings", &[], n as f64);
            }
            // Per-reason figures only for records that carry them (schema v4).
            if let Some(cur) = &s.incomplete_by_reason {
                let prev = db.previous_comparable_scan(&s).ok().flatten().and_then(|p| p.incomplete_by_reason);
                // No comparable earlier scan (NO_BASELINE): nothing increased.
                let up = prev.as_ref().map(|p| crate::reporting::incomplete_increases(cur, p)).unwrap_or_default();
                for reason in REASON_VALUES {
                    let n = cur.get(*reason).copied().unwrap_or(0);
                    let inc = up.iter().find(|i| i.reason == *reason).map(|i| i.current - i.previous).unwrap_or(0);
                    b.put("imvscan_last_scan_files_incomplete_by_reason", &[("reason", *reason)], n as f64);
                    b.put("imvscan_last_scan_incomplete_increase", &[("reason", *reason)], inc as f64);
                }
                b.put("imvscan_last_scan_incomplete_baseline", &[], if prev.is_some() { 1.0 } else { 0.0 });
            }
            if let Some(nu) = &s.not_unpacked_by_format {
                b.put("imvscan_last_scan_files_not_unpacked", &[], nu.values().sum::<u64>() as f64);
            }
            b.put("imvscan_last_scan_read_bytes", &[], s.bytes_read.unwrap_or(0) as f64);
        }
        if let Ok(Some(s)) = db.last_fully_covered_scan()
            && let Some(t) = s.completed_at.as_deref().and_then(parse_rfc3339)
        {
            b.put("imvscan_last_successful_scan_timestamp_seconds", &[], t as f64);
        }
        if let Ok(Some((_, detail))) = db.last_audit("db_check") {
            let ok = serde_json::from_str::<serde_json::Value>(&detail).ok().and_then(|v| v["ok"].as_bool()).unwrap_or(false);
            b.put("imvscan_database_integrity_ok", &[], if ok { 1.0 } else { 0.0 });
        }
        if let Ok(Some(t)) = db.meta("created_unix") {
            b.put("imvscan_state_database_created_timestamp_seconds", &[], t as f64);
        }
    }
    let m = |k: &str| db.meta(k).ok().flatten().unwrap_or(0);
    (m("state_seq"), (m("created_unix"), m("instance")))
}

fn build_generation(b: &mut Builder, paths: &Paths) {
    if let Ok(Some(id)) = crate::generation::current(paths)
        && let Ok(m) = crate::generation::read_manifest(paths, &id)
    {
        let now = crate::generation::eligibility::check(paths, &m);
        if let Some(bp) = m.coverage.get("by_provider").and_then(|v| v.as_object()) {
            for (prov, g) in bp {
                let v = |k: &str| g.get(k).and_then(|x| x.as_u64()).unwrap_or(0) as f64;
                // Rules that a scan does not use are not active.
                let used = now.allows(prov) && m.sources.iter().any(|s| s.provider == *prov);
                b.put("imvscan_signatures_active", &[("provider", prov)], if used { v("rules_active") } else { 0.0 });
                b.put("imvscan_signatures_unsupported", &[("provider", prov)], v("rules_unsupported"));
                b.put("imvscan_signatures_suppressed", &[("provider", prov)], v("rules_suppressed"));
            }
        }
        b.put_known("imvscan_signatures_generation_timestamp_seconds", parse_rfc3339(&m.created_at).map(|t| t as f64));
        b.put("imvscan_signatures_generation_load_memory_bytes", &[], m.load_peak_rss_bytes as f64);
    }
}

fn esc(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn num(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 { format!("{}", v as i64) } else { format!("{v}") }
}

fn sample_line(name: &str, s: &Sample) -> String {
    if s.labels.is_empty() {
        format!("{name} {}\n", num(s.value))
    } else {
        let l: Vec<String> = s.labels.iter().map(|(k, v)| format!("{k}=\"{}\"", esc(v))).collect();
        format!("{name}{{{}}} {}\n", l.join(","), num(s.value))
    }
}

/// Prometheus text exposition format 0.0.4.
pub fn to_prometheus(s: &Snapshot) -> String {
    let mut out = String::new();
    for f in &s.families {
        out += &format!(
            "# HELP {} {}\n# TYPE {} {}\n",
            f.def.name,
            esc(f.def.help),
            f.def.name,
            if f.def.kind == Counter { "counter" } else { "gauge" }
        );
        for x in &f.samples {
            out += &sample_line(f.def.name, x);
        }
    }
    out
}

/// OpenMetrics 1.0 text format (counter family names without `_total`; `# EOF`).
pub fn to_openmetrics(s: &Snapshot) -> String {
    let mut out = String::new();
    for f in &s.families {
        let fam = if f.def.kind == Counter { f.def.name.strip_suffix("_total").unwrap_or(f.def.name) } else { f.def.name };
        out += &format!("# TYPE {fam} {}\n", if f.def.kind == Counter { "counter" } else { "gauge" });
        if !f.def.unit.is_empty() {
            out += &format!("# UNIT {fam} {}\n", f.def.unit);
        }
        out += &format!("# HELP {fam} {}\n", esc(f.def.help));
        for x in &f.samples {
            out += &sample_line(f.def.name, x);
        }
    }
    out + "# EOF\n"
}

pub fn to_json(s: &Snapshot) -> String {
    serde_json::to_string_pretty(s).expect("serialize metrics") + "\n"
}

/// Result of a publication attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Published {
    /// Metrics disabled by configuration; nothing written.
    Disabled,
    /// Files replaced atomically; this snapshot is now the high-water mark.
    Written { state_sequence: i64 },
    /// A newer snapshot was already published; nothing replaced (recorded in the publish state).
    SkippedStale { state_sequence: i64, published_sequence: i64, published_at: String },
}

/// High-water mark of the published snapshot (`metrics/.publish-state.json`). Only
/// `publish` writes it, under `metrics/.lock`.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
pub struct PublishState {
    pub state_sequence: i64,
    #[serde(default)]
    pub state_epoch: (i64, i64),
    pub generated_at: String,
    #[serde(default)]
    pub skipped_stale: u64,
    #[serde(default)]
    pub last_skipped: Option<serde_json::Value>,
}

pub const PUBLISH_STATE_FILE: &str = ".publish-state.json";
pub const LOCK_FILE: &str = ".lock";

pub fn read_publish_state(paths: &Paths) -> Option<PublishState> {
    let t = crate::platform::read_regular_text(&paths.metrics.join(PUBLISH_STATE_FILE), true, 1 << 20).ok()?;
    serde_json::from_str(&t).ok()
}

/// True if `snap` is older than the published high-water mark. Within one database
/// epoch: a lower sequence, or the same sequence with an earlier build time (identical
/// state, but the snapshot timestamp must not move backwards either). Across epochs (the
/// database was re-initialised, so its sequence restarted): the older database creation
/// time, then the earlier build time, is stale.
pub fn is_stale(snap: &Snapshot, hw: &PublishState) -> bool {
    let at = snap.generated_at.as_str();
    if snap.state_epoch == hw.state_epoch {
        (snap.state_sequence, at) < (hw.state_sequence, hw.generated_at.as_str())
    } else {
        (snap.state_epoch.0, at) < (hw.state_epoch.0, hw.generated_at.as_str())
    }
}

/// Publish the snapshot (`imvscan.prom`, `snapshot.json`) per configuration, never
/// replacing a newer one. The snapshot is built by the caller *before* this call; the
/// lock covers only the high-water-mark comparison and the atomic writes.
pub fn publish(paths: &Paths, cfg: &crate::config::MetricsCfg, snap: &Snapshot) -> std::io::Result<Published> {
    if !cfg.enabled {
        return Ok(Published::Disabled);
    }
    crate::platform::ensure_dir(&paths.metrics, crate::platform::DIR_MODE, &crate::platform::paths::TrustPolicy::for_process())?;
    let _lock = crate::platform::lock_exclusive(&paths.metrics.join(LOCK_FILE))?;
    let prev = read_publish_state(paths);
    let state_path = paths.metrics.join(PUBLISH_STATE_FILE);
    if let Some(mut hw) = prev.clone()
        && is_stale(snap, &hw)
    {
        hw.skipped_stale += 1;
        hw.last_skipped = Some(serde_json::json!({
            "state_sequence": snap.state_sequence, "generated_at": snap.generated_at, "at": crate::state::now(),
        }));
        crate::platform::write_atomic(&state_path, (serde_json::to_string_pretty(&hw).expect("serialize") + "\n").as_bytes())?;
        return Ok(Published::SkippedStale {
            state_sequence: snap.state_sequence,
            published_sequence: hw.state_sequence,
            published_at: hw.generated_at,
        });
    }
    // High-water mark first: if the process dies between the writes, a later stale
    // snapshot can still never replace what was (or was about to be) published.
    let hw = PublishState {
        state_sequence: snap.state_sequence,
        state_epoch: snap.state_epoch,
        generated_at: snap.generated_at.clone(),
        skipped_stale: prev.as_ref().map_or(0, |p| p.skipped_stale),
        last_skipped: prev.and_then(|p| p.last_skipped),
    };
    crate::platform::write_atomic(&state_path, (serde_json::to_string_pretty(&hw).expect("serialize") + "\n").as_bytes())?;
    if cfg.prometheus {
        crate::platform::write_atomic(&paths.metrics.join("imvscan.prom"), to_prometheus(snap).as_bytes())?;
    }
    if cfg.json {
        crate::platform::write_atomic(&paths.metrics.join("snapshot.json"), to_json(snap).as_bytes())?;
    }
    Ok(Published::Written { state_sequence: snap.state_sequence })
}

/// Registry rules (also enforced by tests): unique names, `imvscan_` prefix, snake case,
/// counters end in `_total`, a declared unit is the name's suffix (before `_total`),
/// labels only from the bounded allowlist.
pub fn validate_registry() -> Vec<String> {
    const ALLOWED_LABELS: &[&str] = &["provider", "result", "outcome", "reason"];
    let mut errs = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for d in REGISTRY {
        if !seen.insert(d.name) {
            errs.push(format!("{}: duplicate family", d.name));
        }
        if !d.name.starts_with("imvscan_") || !d.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            errs.push(format!("{}: invalid name", d.name));
        }
        let base = match d.kind {
            Counter => d.name.strip_suffix("_total").unwrap_or_else(|| {
                errs.push(format!("{}: counter must end in _total", d.name));
                d.name
            }),
            Gauge => {
                if d.name.ends_with("_total") {
                    errs.push(format!("{}: gauge must not end in _total", d.name));
                }
                d.name
            }
        };
        if !d.unit.is_empty() && !base.ends_with(&format!("_{}", d.unit)) {
            errs.push(format!("{}: unit '{}' is not the name suffix", d.name, d.unit));
        }
        if let Some(l) = d.labels.iter().find(|l| !ALLOWED_LABELS.contains(l)) {
            errs.push(format!("{}: label '{l}' not in the bounded allowlist", d.name));
        }
        if d.help.is_empty() {
            errs.push(format!("{}: empty HELP", d.name));
        }
    }
    errs
}

/// Validate a Prometheus text file: every sample belongs to a declared family with
/// HELP and TYPE, no duplicate label sets, values parse.
pub fn validate_prometheus(text: &str) -> Vec<String> {
    let mut errs = Vec::new();
    let (mut help, mut typ) = (std::collections::BTreeSet::new(), std::collections::BTreeMap::new());
    let mut series = std::collections::BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if let Some(r) = line.strip_prefix("# HELP ") {
            if !help.insert(r.split(' ').next().unwrap_or("").to_string()) {
                errs.push(format!("line {n}: duplicate HELP"));
            }
        } else if let Some(r) = line.strip_prefix("# TYPE ") {
            let mut it = r.split(' ');
            let (name, t) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            if !matches!(t, "counter" | "gauge") {
                errs.push(format!("line {n}: unexpected TYPE {t}"));
            }
            if typ.insert(name.to_string(), t.to_string()).is_some() {
                errs.push(format!("line {n}: duplicate TYPE"));
            }
        } else if line.starts_with('#') || line.is_empty() {
            continue;
        } else {
            let (series_id, value) = match line.rsplit_once(' ') {
                Some(x) => x,
                None => {
                    errs.push(format!("line {n}: malformed sample"));
                    continue;
                }
            };
            let name = series_id.split('{').next().unwrap_or("");
            if !typ.contains_key(name) || !help.contains(name) {
                errs.push(format!("line {n}: sample {name} without HELP/TYPE"));
            }
            if value.parse::<f64>().is_err() {
                errs.push(format!("line {n}: value is not a number"));
            }
            if !series.insert(series_id.to_string()) {
                errs.push(format!("line {n}: duplicate series {series_id}"));
            }
        }
    }
    errs
}

fn valid_metric_name(n: &str) -> bool {
    let mut it = n.bytes();
    it.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b':')
        && it.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn valid_label_name(n: &str) -> bool {
    let mut it = n.bytes();
    it.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_') && it.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

type ParsedSample = (String, Vec<(String, String)>, String);

/// Parse `name{a="x",b="y"} value` → (name, labels, value text). Label values must be
/// quoted with only `\\`, `\"` and `\n` escapes.
fn parse_sample(line: &str) -> Result<ParsedSample, String> {
    let (name, rest) = match line.find(['{', ' ']) {
        Some(i) => (&line[..i], &line[i..]),
        None => return Err("sample without value".into()),
    };
    let mut labels = Vec::new();
    let rest = if let Some(r) = rest.strip_prefix('{') {
        let b = r.as_bytes();
        let mut i = 0;
        loop {
            if b.get(i) == Some(&b'}') {
                i += 1;
                break;
            }
            let eq = r[i..].find('=').ok_or("label without '='")? + i;
            let ln = &r[i..eq];
            if b.get(eq + 1) != Some(&b'"') {
                return Err(format!("label {ln}: value not quoted"));
            }
            let mut j = eq + 2;
            let mut v = String::new();
            loop {
                match b.get(j) {
                    None => return Err("unterminated label value".into()),
                    Some(b'"') => break,
                    Some(b'\\') => {
                        match b.get(j + 1) {
                            Some(b'\\') => v.push('\\'),
                            Some(b'"') => v.push('"'),
                            Some(b'n') => v.push('\n'),
                            _ => return Err("invalid escape in label value".into()),
                        }
                        j += 2;
                    }
                    Some(_) => {
                        let ch = r[j..].chars().next().unwrap_or('\0');
                        v.push(ch);
                        j += ch.len_utf8();
                    }
                }
            }
            labels.push((ln.to_string(), v));
            i = j + 1;
            match b.get(i) {
                Some(b',') => i += 1,
                Some(b'}') => {}
                _ => return Err("expected ',' or '}' after label".into()),
            }
        }
        &r[i..]
    } else {
        rest
    };
    let value = rest.strip_prefix(' ').ok_or("missing space before value")?;
    if value.is_empty() || value.contains(' ') {
        return Err("expected exactly one value and no timestamp".into());
    }
    Ok((name.to_string(), labels, value.to_string()))
}

/// Strict OpenMetrics 1.0 text check (the subset this exporter emits): `# EOF` exactly
/// once and last, no blank lines, TYPE/UNIT/HELP at most once per family and before its
/// samples, families not interleaved, UNIT is the name suffix, counter samples are
/// `<family>_total` with non-negative values, valid metric/label names, quoted and
/// correctly escaped label values, no duplicate label names or series, no timestamps.
pub fn validate_openmetrics(text: &str) -> Vec<String> {
    use std::collections::BTreeSet;
    let mut errs = Vec::new();
    if !text.ends_with("# EOF\n") {
        errs.push("text must end with '# EOF' and a newline".into());
    }
    let lines: Vec<&str> = text.strip_suffix('\n').unwrap_or(text).split('\n').collect();
    let mut types: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_meta: BTreeSet<(String, &str)> = BTreeSet::new();
    let mut closed: BTreeSet<String> = BTreeSet::new();
    let mut current: Option<String> = None;
    let mut has_samples: BTreeSet<String> = BTreeSet::new();
    let mut series = BTreeSet::new();
    let mut switch_to = |fam: &str, current: &mut Option<String>, errs: &mut Vec<String>, n: usize| {
        if current.as_deref() != Some(fam) {
            if let Some(c) = current.take() {
                closed.insert(c);
            }
            if closed.contains(fam) {
                errs.push(format!("line {n}: family {fam} is interleaved with another family"));
            }
            *current = Some(fam.to_string());
        }
    };
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        if *line == "# EOF" {
            if n != lines.len() {
                errs.push(format!("line {n}: '# EOF' is not the last line"));
            }
            continue;
        }
        if line.is_empty() {
            errs.push(format!("line {n}: blank line"));
            continue;
        }
        if let Some(r) = line.strip_prefix("# ") {
            let mut it = r.splitn(3, ' ');
            let (kw, fam, arg) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
            let kw: &'static str = match kw {
                "TYPE" => "TYPE",
                "UNIT" => "UNIT",
                "HELP" => "HELP",
                _ => {
                    errs.push(format!("line {n}: unknown metadata '{kw}'"));
                    continue;
                }
            };
            if !valid_metric_name(fam) {
                errs.push(format!("line {n}: invalid family name '{fam}'"));
            }
            switch_to(fam, &mut current, &mut errs, n);
            if has_samples.contains(fam) {
                errs.push(format!("line {n}: {kw} for {fam} after its samples"));
            }
            if !seen_meta.insert((fam.to_string(), kw)) {
                errs.push(format!("line {n}: duplicate {kw} for {fam}"));
            }
            match kw {
                "TYPE" => {
                    if !matches!(arg, "counter" | "gauge") {
                        errs.push(format!("line {n}: unexpected type '{arg}'"));
                    }
                    if fam.ends_with("_total") && arg == "counter" {
                        errs.push(format!("line {n}: counter family name must not end in _total"));
                    }
                    types.insert(fam.to_string(), arg.to_string());
                }
                "UNIT" if arg.is_empty() || !fam.ends_with(&format!("_{arg}")) => {
                    errs.push(format!("line {n}: unit '{arg}' is not the suffix of {fam}"));
                }
                _ => {}
            }
            continue;
        }
        if line.starts_with('#') {
            errs.push(format!("line {n}: malformed comment"));
            continue;
        }
        let (name, labels, value) = match parse_sample(line) {
            Ok(x) => x,
            Err(e) => {
                errs.push(format!("line {n}: {e}"));
                continue;
            }
        };
        let fam = match types.iter().find(|(f, t)| if *t == "counter" { name == format!("{f}_total") } else { name == **f }) {
            Some((f, t)) => (f.clone(), t.clone()),
            None => {
                errs.push(format!("line {n}: sample {name} has no TYPE (counter samples must be <family>_total)"));
                continue;
            }
        };
        switch_to(&fam.0, &mut current, &mut errs, n);
        has_samples.insert(fam.0.clone());
        let mut ln: Vec<&str> = labels.iter().map(|(k, _)| k.as_str()).collect();
        if let Some(bad) = ln.iter().find(|l| !valid_label_name(l)) {
            errs.push(format!("line {n}: invalid label name '{bad}'"));
        }
        ln.sort();
        if ln.windows(2).any(|w| w[0] == w[1]) {
            errs.push(format!("line {n}: duplicate label name"));
        }
        match value.parse::<f64>() {
            Ok(v) if fam.1 == "counter" && (v.is_nan() || v < 0.0) => errs.push(format!("line {n}: counter value must be >= 0")),
            Ok(_) => {}
            Err(_) => errs.push(format!("line {n}: value '{value}' is not a number")),
        }
        let mut key = labels;
        key.sort();
        if !series.insert((name, key)) {
            errs.push(format!("line {n}: duplicate series"));
        }
    }
    errs
}

/// Bounded-label check of a built snapshot: each sample carries exactly the labels its
/// family declares, with values from the fixed sets (`provider`: the given registry ids).
pub fn validate_labels(snap: &Snapshot, providers: &[&str]) -> Vec<String> {
    let mut errs = Vec::new();
    for f in &snap.families {
        for s in &f.samples {
            let keys: Vec<&str> = s.labels.keys().map(String::as_str).collect();
            let mut want: Vec<&str> = f.def.labels.to_vec();
            want.sort();
            if keys != want {
                errs.push(format!("{}: labels {keys:?} != declared {want:?}", f.def.name));
            }
            for (k, v) in &s.labels {
                let ok = match k.as_str() {
                    "result" => RESULT_VALUES.contains(&v.as_str()),
                    "outcome" => OUTCOME_VALUES.contains(&v.as_str()),
                    "reason" => REASON_VALUES.contains(&v.as_str()),
                    "provider" => providers.contains(&v.as_str()),
                    _ => false,
                };
                if !ok {
                    errs.push(format!("{}: label {k}=\"{v}\" outside the bounded set", f.def.name));
                }
            }
        }
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_valid() {
        assert_eq!(validate_registry(), Vec::<String>::new());
    }

    fn snap(seq: i64, at: &str) -> Snapshot {
        Snapshot {
            schema_version: METRICS_SCHEMA_VERSION,
            generated_at: at.into(),
            state_sequence: seq,
            state_epoch: (100, 7),
            families: vec![],
        }
    }

    #[test]
    fn staleness_orders_by_sequence_then_build_time() {
        let hw = PublishState {
            state_sequence: 10,
            state_epoch: (100, 7),
            generated_at: "2026-12-06T00:00:01.000Z".into(),
            ..Default::default()
        };
        assert!(is_stale(&snap(9, "2026-12-06T09:00:00.000Z"), &hw), "lower sequence is stale even if built later");
        assert!(is_stale(&snap(10, "2026-12-06T00:00:00.999Z"), &hw), "same state, earlier build: timestamp must not regress");
        assert!(!is_stale(&snap(10, "2026-12-06T00:00:01.000Z"), &hw), "identical snapshot may be republished");
        assert!(!is_stale(&snap(11, "2026-12-05T00:00:00.000Z"), &hw), "newer state wins even with an older clock");
        // Re-initialised database: its sequence restarts, but its newer epoch is not stale.
        let mut s = snap(1, "2026-12-06T00:00:02.000Z");
        s.state_epoch = (200, 9);
        assert!(!is_stale(&s, &hw), "a re-initialised database must not be blocked by the old sequence");
        s.state_epoch = (50, 9);
        s.state_sequence = 99;
        assert!(is_stale(&s, &hw), "a snapshot of an older database is stale");
    }

    #[test]
    fn openmetrics_validator_accepts_own_output_and_rejects_violations() {
        let mut fams = Vec::new();
        for d in REGISTRY {
            let labels: BTreeMap<String, String> = d
                .labels
                .iter()
                .map(|l| {
                    (
                        l.to_string(),
                        match *l {
                            "result" => "clean",
                            "outcome" => "failed",
                            "reason" => "size_limit",
                            _ => "prov\\\"x\n",
                        }
                        .to_string(),
                    )
                })
                .collect();
            fams.push(Family { def: d.clone(), samples: vec![Sample { labels, value: 1.5 }] });
        }
        let s = Snapshot { schema_version: 2, generated_at: "x".into(), state_sequence: 1, state_epoch: (0, 0), families: fams };
        assert_eq!(validate_openmetrics(&to_openmetrics(&s)), Vec::<String>::new());
        assert_eq!(validate_prometheus(&to_prometheus(&s)), Vec::<String>::new());
        assert!(validate_openmetrics("# TYPE a counter\n# HELP a h\na_total 1\n# EOF\n").is_empty());
        for bad in [
            "# TYPE a counter\na_total 1\n",                                        // no EOF
            "# TYPE a counter\na 1\n# EOF\n",                                       // counter sample without _total
            "# TYPE a counter\na_total -1\n# EOF\n",                                // negative counter
            "# TYPE a_seconds gauge\n# UNIT a_seconds bytes\na_seconds 1\n# EOF\n", // unit not suffix
            "# TYPE a gauge\na 1\n\n# EOF\n",                                       // blank line
            "# TYPE a gauge\na 1\n# TYPE b gauge\nb 1\na 2\n# EOF\n",               // interleaved
            "# TYPE a gauge\na{x=\"1\",x=\"2\"} 1\n# EOF\n",                        // duplicate label name
            "# TYPE a gauge\na{x=1} 1\n# EOF\n",                                    // unquoted value
            "# TYPE a gauge\na 1 1700000000\n# EOF\n",                              // sample timestamp
            "# TYPE a gauge\na 1\na 2\n# EOF\n",                                    // duplicate series
            "# TYPE a gauge\n# EOF\na 1\n",                                         // EOF not last
        ] {
            assert!(!validate_openmetrics(bad).is_empty(), "accepted: {bad:?}");
        }
    }

    #[test]
    fn rfc3339() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2026-12-05T17:22:18.123Z"), Some(1_796_491_338));
        assert_eq!(parse_rfc3339("garbage"), None);
    }
}
