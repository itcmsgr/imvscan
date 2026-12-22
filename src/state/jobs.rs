// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Scan-job completion and interruption: cache, completion or interruption record and counters written in one transaction
// Implements: ADR-044, ADR-046, R39
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — completion transaction implementation and tests
// Assisted-by: Claude Code (Anthropic) — interruption transaction implementation
// Assisted-by: Claude Code (Anthropic) — per-reason incomplete counts recorded at completion
// =============================================================================
//! Scan-job completion: one transaction writes the cache, the completion record
//! and the cumulative counters. Called only after the canonical report file has
//! been staged (it is published after the commit, or by the next run's settlement),
//! so a `complete` row always has its report (an interrupted process leaves the row
//! `running` → recovered as `interrupted`).

use rusqlite::params;

use super::{Db, StateError, bump, now};
use crate::model::{CacheUse, FileResult};
use crate::reporting::{Counts, Metrics};

pub struct Completion<'a> {
    pub id: &'a str,
    pub result: &'a str,
    pub exit_code: i32,
    pub counts: &'a Counts,
    pub metrics: &'a Metrics,
    pub report_path: Option<&'a str>,
    /// Absolute scan roots (cache rows below them that were not seen are retired).
    pub roots: &'a [String],
    /// Fingerprints of the generation the cache records were computed with.
    pub fps: Option<&'a crate::engine::cache::Fingerprints>,
    /// Coverage-relevant scan policy (with the roots, the key of the previous-scan comparison).
    pub policy: &'a str,
    /// Not-unpacked containers per format (`detection_coverage.containers_by_format`).
    pub not_unpacked_by_format: &'a std::collections::BTreeMap<String, u64>,
}

/// Name of the cumulative counter of incomplete files with `reason` (a fixed-set key).
pub fn incomplete_reason_counter(reason: &str) -> String {
    format!("files_incomplete_{reason}_total")
}

fn prefix_bounds(root: &str) -> (Vec<u8>, Vec<u8>) {
    let mut lo = root.as_bytes().to_vec();
    if lo.last() != Some(&b'/') {
        lo.push(b'/');
    }
    let mut hi = lo.clone();
    *hi.last_mut().unwrap() += 1; // '/' + 1 = '0': every path with this prefix sorts in [lo, hi)
    (lo, hi)
}

impl Db {
    pub fn complete_scan(&mut self, c: &Completion<'_>, results: &[FileResult]) -> Result<CacheStats, StateError> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut st = CacheStats::default();
        {
            let mut put = tx.prepare(
                "INSERT OR REPLACE INTO cache(path, dev_major, dev_minor, ino, size, mtime_s, mtime_ns, ctime_s, ctime_ns, \
                 hash_fp, body_fp, yara_fp, md5, sha1, sha256, findings, scan_id, seen_scan) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?17)",
            )?;
            let mut seen = tx.prepare("UPDATE cache SET seen_scan = ?2 WHERE path = ?1")?;
            let fps = c.fps;
            for r in results {
                if let (Some(rec), Some(fps)) = (&r.cache_put, fps) {
                    let i = &rec.ident;
                    put.execute(params![
                        r.path_bytes,
                        i.dev_major,
                        i.dev_minor,
                        i.ino as i64,
                        i.size as i64,
                        i.mtime.0,
                        i.mtime.1,
                        i.ctime.0,
                        i.ctime.1,
                        fps.hash,
                        fps.body,
                        fps.yara,
                        rec.digests.md5.map(|d| d.to_vec()),
                        rec.digests.sha1.map(|d| d.to_vec()),
                        rec.digests.sha256.map(|d| d.to_vec()),
                        crate::engine::cache::encode_payload(&rec.findings, rec.not_unpacked.as_deref()).expect("serialize findings"),
                        c.id,
                    ])?;
                    st.stored += 1;
                } else if r.cache == CacheUse::Hit {
                    seen.execute(params![r.path_bytes, c.id])?;
                }
            }
            for root in c.roots {
                let (lo, hi) = prefix_bounds(root);
                st.retired += tx.execute(
                    "DELETE FROM cache WHERE seen_scan != ?1 AND (path = ?2 OR (path >= ?3 AND path < ?4))",
                    params![c.id, root.as_bytes(), lo, hi],
                )? as u64;
            }
        }
        let (k, m) = (c.counts, c.metrics);
        let n = tx.execute(
            "UPDATE scans SET status = 'complete', completed_at = ?2, completed_unix = ?3, result = ?4, exit_code = ?5, \
             files_discovered = ?6, files_scanned = ?7, files_cache_hit = ?8, files_hash_reevaluated = ?9, files_incomplete = ?10, \
             files_detected = ?11, findings = ?12, corpus_bytes = ?13, bytes_read = ?14, load_ms = ?15, scan_ms = ?16, wall_ms = ?17, \
             cpu_ms = ?18, peak_rss_bytes = ?19, report_path = ?20, policy = ?21, incomplete_by_reason = ?22, \
             not_unpacked_by_format = ?23 WHERE id = ?1 AND status = 'running'",
            params![
                c.id,
                now(),
                unix_now(),
                c.result,
                c.exit_code,
                k.files_discovered as i64,
                k.files_scanned as i64,
                k.files_cache_hit as i64,
                k.files_hash_reevaluated as i64,
                k.files_incomplete as i64,
                k.files_detected as i64,
                k.findings as i64,
                m.corpus_bytes as i64,
                m.bytes_read as i64,
                m.load_ms as i64,
                m.scan_ms as i64,
                m.wall_ms as i64,
                m.cpu_time_ms.map(|v| v as i64),
                m.peak_rss_bytes.map(|v| v as i64),
                c.report_path,
                c.policy,
                serde_json::to_string(&k.incomplete_by_reason).map_err(|e| StateError::io(e.to_string()))?,
                serde_json::to_string(c.not_unpacked_by_format).map_err(|e| StateError::io(e.to_string()))?,
            ],
        )?;
        if n != 1 {
            return Err(StateError::io(format!("scan {} is no longer running (recovered as interrupted?); completion refused", c.id)));
        }
        for (name, v) in [
            ("scans_total", 1),
            (
                match c.result {
                    "DETECTED" => "scans_detected_total",
                    "INCOMPLETE" => "scans_incomplete_total",
                    _ => "scans_clean_total",
                },
                1,
            ),
            ("files_discovered_total", k.files_discovered as i64),
            ("files_scanned_total", k.files_scanned as i64),
            ("files_cache_hit_total", k.files_cache_hit as i64),
            ("files_hash_reevaluated_total", k.files_hash_reevaluated as i64),
            ("files_incomplete_total", k.files_incomplete as i64),
            ("files_detected_total", k.files_detected as i64),
            ("findings_total", k.findings as i64),
            ("bytes_read_total", m.bytes_read as i64),
            ("corpus_bytes_total", m.corpus_bytes as i64),
        ] {
            bump(&tx, name, v)?;
        }
        for (reason, &v) in k.incomplete_by_reason.iter().filter(|(_, v)| **v > 0) {
            bump(&tx, &incomplete_reason_counter(reason), v as i64)?;
        }
        let not_unpacked: u64 = c.not_unpacked_by_format.values().sum();
        if not_unpacked > 0 {
            bump(&tx, "files_not_unpacked_total", not_unpacked as i64)?;
        }
        tx.commit()?;
        Ok(st)
    }
}

/// A job ended early by a cooperative cancellation, with what it scanned until then.
pub struct Interruption<'a> {
    pub id: &'a str,
    /// Result of the files finished before the interruption (never COMPLETE_NO_MATCH).
    pub result: &'a str,
    pub exit_code: i32,
    pub counts: &'a Counts,
    pub metrics: &'a Metrics,
    /// The partial report (`reports/<id>.partial.json`), if it was persisted.
    pub report_path: Option<&'a str>,
    /// The caller's cancellation code (the CLI: the signal number).
    pub code: usize,
}

impl Db {
    /// Record a `running` job as `interrupted` with its partial counts, in one transaction
    /// with `scans_interrupted_total` and an audit record. Partial results are never cached
    /// and never count as a completed scan. Returns whether this call changed the record.
    pub fn interrupt_scan(&mut self, i: &Interruption<'_>) -> Result<bool, StateError> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (k, m) = (i.counts, i.metrics);
        let n = tx.execute(
            "UPDATE scans SET status = 'interrupted', completed_at = ?2, completed_unix = ?3, result = ?4, exit_code = ?5, \
             files_discovered = ?6, files_scanned = ?7, files_cache_hit = ?8, files_hash_reevaluated = ?9, files_incomplete = ?10, \
             files_detected = ?11, findings = ?12, corpus_bytes = ?13, bytes_read = ?14, load_ms = ?15, scan_ms = ?16, wall_ms = ?17, \
             cpu_ms = ?18, peak_rss_bytes = ?19, report_path = ?20 WHERE id = ?1 AND status = 'running'",
            params![
                i.id,
                now(),
                unix_now(),
                i.result,
                i.exit_code,
                k.files_discovered as i64,
                k.files_scanned as i64,
                k.files_cache_hit as i64,
                k.files_hash_reevaluated as i64,
                k.files_incomplete as i64,
                k.files_detected as i64,
                k.findings as i64,
                m.corpus_bytes as i64,
                m.bytes_read as i64,
                m.load_ms as i64,
                m.scan_ms as i64,
                m.wall_ms as i64,
                m.cpu_time_ms.map(|v| v as i64),
                m.peak_rss_bytes.map(|v| v as i64),
                i.report_path,
            ],
        )?;
        if n == 1 {
            bump(&tx, "scans_interrupted_total", 1)?;
            tx.execute(
                "INSERT INTO audit(ts, uid, action, detail) VALUES (?1, ?2, 'scan_interrupted', ?3)",
                params![
                    now(),
                    super::uid(),
                    serde_json::json!({ "scan_id": i.id, "code": i.code, "result": i.result, "files_scanned": k.files_scanned })
                        .to_string()
                ],
            )?;
        }
        tx.commit()?;
        Ok(n == 1)
    }
}

#[derive(Debug, Default, Clone, Copy, serde::Serialize)]
pub struct CacheStats {
    pub stored: u64,
    pub retired: u64,
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
