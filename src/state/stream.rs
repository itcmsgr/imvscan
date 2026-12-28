// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: What a scan writes to the database while it runs: cache rows in batches, and its findings at once, so that they survive a killed scan
// Implements: ADR-021, ADR-072, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — batches during the scan
// =============================================================================
//! What a scan writes while it runs, so that it does not wait in memory for the end. Short transactions on
//! the connection of the job and on its main thread.
//!
//! **Findings** of detected and suspicious files are saved after at most [`FLUSH`], or earlier if there are
//! many. They are there for a scan that ends without a report: killed, out of memory, power loss, full disk. A
//! scan with a report removes them again in the transaction that records it. `imvscan report detections`
//! shows what was saved. This is never the result of a scan: the scan did not check every file.
//!
//! **Cache rows**: every row is valid for itself (identity of the file and fingerprints of the rules), so
//! the next scan can use what a killed one has stored. Nothing is removed here: only a completed scan knows
//! which files are gone ([`super::jobs`]).
//!
//! If the database is busy, a limited number waits in memory; then the scan waits. If it cannot be written,
//! the scan goes on: without the cache, and with the findings in the report only.

use std::time::{Duration, Instant};

use rusqlite::{ErrorCode, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::jobs::{CacheRow, put_cache};
use super::{BUSY_TIMEOUT, Db, StateError, bump};
use crate::engine::cache::Fingerprints;
use crate::model::{DetectionStatus, FileResult};
use crate::platform::failure::{fault_error, fault_point};

/// A batch of cache rows is written when it has this many rows or bytes.
const BATCH_ROWS: usize = 1_000;
const BATCH_BYTES: usize = 1 << 20;
/// Findings are saved when they are this old, or so many files or bytes.
const FLUSH: Duration = Duration::from_millis(900);
const FLUSH_FILES: usize = 256;
const FLUSH_BYTES: usize = 1 << 20;
/// So many batches wait in memory for a busy database.
const WAIT: usize = 4;
/// The longest wait without a look at the stop request.
const STEP: Duration = Duration::from_millis(200);
/// Counter: files with saved findings of scans that ended without a report.
pub const SAVED_COUNTER: &str = "interrupted_detections_total";

/// The status with which a result is saved before the scan has ended; None: it is not saved. This is the
/// only place that decides it. Files that are shown for another reason are no findings.
fn saved_as(r: &FileResult) -> Option<&'static str> {
    match r.detection_status() {
        DetectionStatus::Detected => Some("DETECTED"),
        DetectionStatus::Suspicious => Some("SUSPICIOUS"),
        DetectionStatus::TestFile | DetectionStatus::NoDetection | DetectionStatus::NotScanned | DetectionStatus::Error => None,
    }
}

struct Finding {
    path: Vec<u8>,
    status: &'static str,
    /// The result as in the report.
    result: String,
}

enum Failure {
    Busy,
    Other(String),
}

impl From<rusqlite::Error> for Failure {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::SqliteFailure(f, _) if f.code == ErrorCode::DatabaseBusy => Failure::Busy,
            e => Failure::Other(e.to_string()),
        }
    }
}

impl Failure {
    fn text(self) -> String {
        match self {
            Failure::Busy => "the database was busy for too long".into(),
            Failure::Other(e) => e,
        }
    }
}

/// How the writing ended.
#[derive(Default)]
pub struct Written {
    /// New cache records.
    pub stored: u64,
    /// Why the cache was given up.
    pub cache_error: Option<String>,
    /// Why findings were not saved.
    pub finding_error: Option<String>,
}

/// The connection of a running job.
struct Job<'a> {
    db: &'a mut Db,
    id: &'a str,
    stopped: &'a dyn Fn() -> bool,
}

impl Job<'_> {
    /// One transaction. If the database is busy: an error at once, or after the usual time with `wait`.
    fn write<T>(&mut self, wait: bool, fault: &str, put: impl Fn(&Transaction<'_>, &str) -> rusqlite::Result<T>) -> Result<T, Failure> {
        if fault_error(fault) {
            return Err(Failure::Other("injected fault".into()));
        }
        let mut left = if wait { BUSY_TIMEOUT } else { Duration::ZERO };
        loop {
            let step = left.min(STEP);
            self.db.conn.busy_timeout(step)?;
            let r = self.attempt(&put);
            self.db.conn.busy_timeout(BUSY_TIMEOUT)?;
            left -= step;
            if !matches!(r, Err(Failure::Busy)) || left.is_zero() || (self.stopped)() {
                return r;
            }
        }
    }

    fn attempt<T>(&mut self, put: &impl Fn(&Transaction<'_>, &str) -> rusqlite::Result<T>) -> Result<T, Failure> {
        let tx = self.db.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A job that another process has settled writes nothing more.
        let running = tx.query_row("SELECT 1 FROM scans WHERE id = ?1 AND status = 'running'", [self.id], |_| Ok(())).optional()?;
        if running.is_none() {
            return Err(Failure::Other(format!("scan {} is no longer recorded as running", self.id)));
        }
        let out = put(&tx, self.id)?;
        tx.commit()?;
        Ok(out)
    }
}

pub struct Stream<'a> {
    job: Job<'a>,
    /// None: this scan has no cache.
    fps: Option<&'a Fingerprints>,
    rows: Vec<CacheRow>,
    row_bytes: usize,
    /// The next attempt is made with so many batches.
    due: usize,
    findings: Vec<Finding>,
    finding_bytes: usize,
    /// When the oldest one came, or the last attempt was made.
    since: Instant,
    /// Until then the next attempt is made with so many batches.
    findings_due: usize,
    done: Written,
}

impl<'a> Stream<'a> {
    pub fn new(db: &'a mut Db, id: &'a str, fps: Option<&'a Fingerprints>, stopped: &'a dyn Fn() -> bool) -> Self {
        Stream {
            job: Job { db, id, stopped },
            fps,
            rows: Vec::new(),
            row_bytes: 0,
            due: 1,
            findings: Vec::new(),
            finding_bytes: 0,
            since: Instant::now(),
            findings_due: 1,
            done: Written::default(),
        }
    }

    /// Take from `r` what is written during the scan, and write what is due.
    pub fn add(&mut self, r: &mut FileResult) {
        if let Some(status) = saved_as(r).filter(|_| self.done.finding_error.is_none()) {
            let result = serde_json::to_string(r).expect("serialize a result");
            if self.findings.is_empty() {
                self.since = Instant::now();
            }
            self.finding_bytes += r.path_bytes.len() + result.len();
            self.findings.push(Finding { path: r.path_bytes.clone(), status, result });
        }
        self.tick();
        let Some(row) = CacheRow::take(r).filter(|_| self.fps.is_some() && self.done.cache_error.is_none()) else { return };
        self.row_bytes += row.bytes();
        self.rows.push(row);
        if self.rows.len() >= self.due * BATCH_ROWS || self.row_bytes >= self.due * BATCH_BYTES {
            self.store(self.due >= WAIT);
        }
    }

    /// Save the findings that are due. Called also while no result arrives.
    pub fn tick(&mut self) {
        let many = |n: usize| self.findings.len() >= n * FLUSH_FILES || self.finding_bytes >= n * FLUSH_BYTES;
        let old = self.since.elapsed() >= FLUSH;
        if !self.findings.is_empty() && (old || many(self.findings_due)) {
            self.save(many(WAIT));
        }
    }

    /// Write the rest.
    pub fn finish(mut self) -> Written {
        if !self.findings.is_empty() {
            self.save(true);
        }
        if !self.rows.is_empty() {
            self.store(true);
        }
        self.done
    }

    /// `last`: wait for a busy database, and give up after an error.
    fn save(&mut self, last: bool) {
        let findings = &self.findings;
        let saved = self.job.write(last, "finding_write", |tx, id| {
            let mut put =
                tx.prepare_cached("INSERT INTO detections(scan_id, path, status, result, result_sha256) VALUES (?1, ?2, ?3, ?4, ?5)")?;
            findings.iter().try_for_each(|f| put.execute(params![id, f.path, f.status, f.result, sha256(&f.result)]).map(drop))
        });
        match saved {
            Err(e) if last => self.done.finding_error = Some(e.text()),
            Err(_) => {
                (self.since, self.findings_due) = (Instant::now(), self.findings_due + 1);
                return;
            }
            Ok(()) => {}
        }
        (self.findings, self.finding_bytes, self.findings_due) = (Vec::new(), 0, 1);
        fault_point("findings_saved");
    }

    fn store(&mut self, wait: bool) {
        let (Some(fps), rows) = (self.fps, &self.rows) else { return };
        match self.job.write(wait, "batch_write", |tx, id| put_cache(tx, id, fps, rows)) {
            Ok(n) => self.done.stored += n,
            Err(Failure::Busy) if !wait => {
                self.due += 1;
                return;
            }
            Err(e) => self.done.cache_error = Some(e.text()),
        }
        (self.rows, self.row_bytes, self.due) = (Vec::new(), 0, 1);
        fault_point("batch_stored");
    }
}

fn sha256(result: &str) -> [u8; 32] {
    Sha256::digest(result.as_bytes()).into()
}

/// The scan `id` has a report, or its record is removed: its saved findings are not needed any more.
pub(super) fn forget(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM detections WHERE scan_id = ?1", [id]).map(drop)
}

/// The scan `id` ends here without a report. Returns the number of files with saved findings, which this
/// adds to the counter. For the transaction that takes the scan out of the status `running`, so that they are counted
/// once.
pub(super) fn settle(tx: &Transaction<'_>, id: &str) -> Result<u64, StateError> {
    let n: i64 = tx.query_row("SELECT COUNT(*) FROM detections WHERE scan_id = ?1", [id], |r| r.get(0))?;
    if n > 0 {
        bump(tx, SAVED_COUNTER, n)?;
    }
    Ok(n as u64)
}

/// What a scan without a report has saved.
#[derive(Default)]
pub struct Saved {
    /// Results as in the report, by path.
    pub files: Vec<serde_json::Value>,
    /// Rows whose content is not what was written.
    pub damaged: u64,
}

impl Db {
    /// Scans that ended without a report and have saved findings, newest first, with the number of files.
    pub fn scans_with_saved_findings(&self) -> Result<Vec<(String, u64)>, StateError> {
        let mut st = self.conn.prepare(
            "SELECT s.id, COUNT(*) FROM scans s JOIN detections d ON d.scan_id = s.id WHERE s.status != 'running' \
             GROUP BY s.id ORDER BY s.started_unix DESC, s.id DESC",
        )?;
        let v = st.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?.collect::<Result<_, _>>()?;
        Ok(v)
    }

    /// The number of files with saved findings of the scan `id`.
    pub fn files_with_saved_findings(&self, id: &str) -> Result<u64, StateError> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM detections WHERE scan_id = ?1", [id], |r| r.get::<_, i64>(0))? as u64)
    }

    /// Those of the scan `id`; none if it has a report.
    pub fn saved_findings(&self, id: &str) -> Result<Saved, StateError> {
        let mut st = self.conn.prepare("SELECT result, result_sha256 FROM detections WHERE scan_id = ?1 ORDER BY path")?;
        let mut rows = st.query([id])?;
        let mut saved = Saved::default();
        while let Some(r) = rows.next()? {
            let (result, sum) = (r.get_ref(0)?.as_str().ok(), r.get_ref(1)?.as_blob().ok());
            match result.filter(|t| sum == Some(&sha256(t)[..])).and_then(|t| serde_json::from_str(t).ok()) {
                Some(v) => saved.files.push(v),
                None => saved.damaged += 1,
            }
        }
        Ok(saved)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Disposition, Engine};
    use crate::private_dir::PrivateDir;

    fn result(path: &str, found: bool) -> FileResult {
        let finding = crate::model::Finding {
            engine: Engine::Hash,
            rule_id: "local.ndb:1:Test.Marker".into(),
            rule_name: "Test.Marker".into(),
            source: "local.ndb".into(),
            provider: "local".into(),
            author: None,
            rule_metadata: Default::default(),
            content_view: None,
            class: Default::default(),
        };
        let findings = if found { vec![finding] } else { vec![] };
        FileResult::new(path.into(), false, 1, Disposition::Scanned, vec![], findings, false, 0)
    }

    fn database(d: &PrivateDir) -> Db {
        let mut db = Db::open(&d.join("db/state.sqlite")).unwrap();
        db.begin_scan("SCAN-1-1", "2026-01-01T00:00:00Z", 1, None, "user", &["/t".into()]).unwrap();
        db
    }

    fn rows(d: &PrivateDir) -> i64 {
        let c = rusqlite::Connection::open(d.join("db/state.sqlite")).unwrap();
        c.query_row("SELECT COUNT(*) FROM detections", [], |r| r.get(0)).unwrap()
    }

    /// The loss window: a finding does not wait for more findings, nor for the next file.
    #[test]
    fn a_finding_is_saved_when_it_is_old_enough_and_others_never() {
        let d = PrivateDir::new("stream-window");
        let mut db = database(&d);
        let mut s = Stream::new(&mut db, "SCAN-1-1", None, &|| false);
        s.add(&mut result("/t/none", false));
        s.add(&mut result("/t/found", true));
        std::thread::sleep(FLUSH);
        s.tick();
        assert_eq!(rows(&d), 1);
        for i in 0..FLUSH_FILES {
            s.add(&mut result(&format!("/t/{i}"), true));
        }
        assert_eq!(rows(&d), 1 + FLUSH_FILES as i64, "many are saved at once");
    }

    /// A match that is not malware is no detection: alone it is not saved. Such a file is still named in the report.
    #[test]
    fn a_file_with_other_findings_only_is_not_saved() {
        let d = PrivateDir::new("stream-other");
        let mut db = database(&d);
        let mut s = Stream::new(&mut db, "SCAN-1-1", None, &|| false);
        let with = |path: &str, malware: bool| {
            let mut other = result("/x", true).findings;
            other.iter_mut().for_each(|f| (f.class, f.rule_name) = (crate::model::FindingClass::Pua, "Test.Other".into()));
            if malware {
                other.extend(result("/x", true).findings);
            }
            FileResult::new(path.into(), false, 1, Disposition::Scanned, vec![], other, false, 0)
        };
        let mut only = with("/t/other", false);
        assert!(only.is_named() && !only.needs_review());
        s.add(&mut only);
        s.add(&mut with("/t/both", true));
        assert!(s.finish().finding_error.is_none());
        let c = rusqlite::Connection::open(d.join("db/state.sqlite")).unwrap();
        let (n, text): (i64, String) = c.query_row("SELECT COUNT(*), result FROM detections", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert!(n == 1 && text.contains("/t/both") && text.contains("Test.Marker") && text.contains("Test.Other"), "{n} {text}");
    }

    /// Findings that wait for a busy database are saved later, and once.
    #[test]
    fn a_busy_database_delays_findings_and_loses_none() {
        let d = PrivateDir::new("stream-busy");
        let mut db = database(&d);
        let other = rusqlite::Connection::open(d.join("db/state.sqlite")).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut s = Stream::new(&mut db, "SCAN-1-1", None, &|| false);
        for i in 0..FLUSH_FILES + 9 {
            s.add(&mut result(&format!("/t/{i}"), true));
        }
        assert_eq!(rows(&d), 0);
        other.execute_batch("ROLLBACK").unwrap();
        assert!(s.finish().finding_error.is_none());
        assert_eq!(rows(&d), FLUSH_FILES as i64 + 9);
    }

    /// A job that was settled as interrupted meanwhile can add nothing to what was counted.
    #[test]
    fn a_settled_job_saves_nothing_more() {
        let d = PrivateDir::new("stream-settled");
        let mut db = database(&d);
        db.conn.execute("UPDATE scans SET status = 'interrupted'", []).unwrap();
        let mut s = Stream::new(&mut db, "SCAN-1-1", None, &|| false);
        s.add(&mut result("/t/found", true));
        assert!(s.finish().finding_error.unwrap().contains("no longer recorded as running"));
        assert_eq!(rows(&d), 0);
    }
}
