// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Operational state database: schema, automatic migrations through the safe migration routine, scan-job lifecycle and liveness, strictly read-only access and audit records
// Implements: ADR-044, ADR-046
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — SQLite state implementation and migration tests
// Assisted-by: Claude Code (Anthropic) — schema v2 migration, failed status and state-sequence design
// Assisted-by: Claude Code (Anthropic) — damaged-database detection and atomic database creation
// Assisted-by: Claude Code (Anthropic) — job liveness binding and write-free read-only database access
// Assisted-by: Claude Code (Anthropic) — read-only open race with the last writer and symlink-free state directory creation
// Assisted-by: Claude Code (Anthropic) — schema v4 incomplete-reason columns and comparable-scan lookup
// Assisted-by: Claude Code (Anthropic) — automatic migration through the safe migration routine and shared writer lock
// Assisted-by: Claude Code (Anthropic) — recorded file coverage and last fully covered scan
// Assisted-by: Claude Code (Anthropic) — bounded boot-id read, created-only state directory mode and same-descriptor database inspection
// =============================================================================
//! Operational state: SQLite (`db/state.sqlite`, WAL).
//!
//! * `scans`: one row per scan job. Lifecycle `running` → `complete` (written in the
//!   same transaction as the cache and counters, after the report file was
//!   staged; it is published only after the commit), → `failed` (the job began and
//!   then ended with a configuration or internal error; `failure_reason` says why;
//!   schema v2) or → `interrupted` (recovered later when the owning process is proven
//!   gone without any record). Neither a failed nor an interrupted scan ever gets a
//!   completion record or a published report. A detection is a *result* of a
//!   `complete` job, never a failure.
//! * `cache`: incremental-scan cache, only COMPLETE results; eligibility is decided
//!   by the engine from file identity + generation component fingerprints.
//! * `counters`: monotonic cumulative counters, never touched by retention (ADR-046).
//! * `audit`: administrative events (compile, activate, migrate, retention).
//! * `meta` (v2): `created_unix` (when this database was initialised; a change tells
//!   Prometheus that every counter was reset) and `state_seq`, a monotonic sequence
//!   advanced by triggers in the same transaction as every write to `scans`,
//!   `counters` and `audit`. The metrics snapshot carries the sequence it was read
//!   at, so publication can refuse to move backwards (ADR-045).
//! * v3: `scans.proc_start`, the start time of the job's process (clock ticks after boot,
//!   `/proc/<pid>/stat` field 22). With `boot_id` and `pid` it identifies the process that
//!   runs the job, so a `running` record is only treated as running while exactly that
//!   process exists ([`job_liveness`]); a reused pid has a different start time.
//! * v4: per completed scan, `scans.policy` (the coverage-relevant scan policy, see
//!   `scanjob::policy_key`), `scans.incomplete_by_reason` (JSON: incomplete files per reason,
//!   the fixed set `model::INCOMPLETE_REASONS`) and `scans.not_unpacked_by_format` (JSON:
//!   not-unpacked containers per format; not incomplete). They let a read-only command compare
//!   a scan with the previous comparable one ([`Db::previous_comparable_scan`]) without
//!   reading report files. NULL in records written before v4.
//! * v5: `scans.files_suspicious`, files with a strong finding of the PHP analysis and no rule
//!   match. NULL when the number is not known: in records written before v5 and for scans without
//!   the analysis. A reader shows that as unknown, never as 0.
//! * v6: `scans.files_test`, EICAR test files (never part of `files_detected`). NULL in records
//!   written before v6.
//! * v7: `feed_updates`, one row for each `feeds update` ([`updates`]).
//! * v8: `scans.files_other_findings`, files with findings that are not malware. NULL in records
//!   written before v8: not known, never 0.
//! * v9: `detections`, findings that a scan saved while it ran; only those of scans without a report
//!   stay ([`stream`]).
//!
//! Read-only commands open the database with [`Db::open_read`], which never creates or
//! writes any file (not the database, its write-ahead log or its shared-memory index).
//!
//! Schema version = `PRAGMA user_version`. An older database is migrated automatically,
//! with a backup, by the first writing command that opens it ([`Db::open`]), or by
//! `imvscan db migrate` (package scripts: `db migrate --if-needed`); see [`migrate`].
//! Read-only commands never migrate. Newer databases are refused (no downgrade).

use std::path::{Path, PathBuf};

pub mod baseline;
pub mod early;
pub mod jobs;
pub mod migrate;
pub mod plan;
pub mod postponed;
pub mod rules_wait;
pub mod stream;
pub mod updates;
pub mod verified;

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;

use crate::governor::heavy::Gate;

pub const DB_SCHEMA_VERSION: i64 = 9;

/// Migration `i` takes the schema from version `i` to `i + 1` (public so tests can build
/// an older database exactly as an older build would have).
pub const MIGRATIONS: &[&str] = &[
    // v1
    r#"
CREATE TABLE scans (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  started_unix INTEGER NOT NULL,
  completed_at TEXT,
  completed_unix INTEGER,
  status TEXT NOT NULL CHECK (status IN ('running','complete','interrupted')),
  pid INTEGER NOT NULL,
  boot_id TEXT NOT NULL,
  generation TEXT,
  mode TEXT NOT NULL,
  roots TEXT NOT NULL,
  result TEXT,
  exit_code INTEGER,
  files_discovered INTEGER, files_scanned INTEGER, files_cache_hit INTEGER, files_hash_reevaluated INTEGER,
  files_incomplete INTEGER, files_detected INTEGER, findings INTEGER,
  corpus_bytes INTEGER, bytes_read INTEGER, load_ms INTEGER, scan_ms INTEGER, wall_ms INTEGER,
  cpu_ms INTEGER, peak_rss_bytes INTEGER, report_path TEXT
);
CREATE INDEX scans_started ON scans(started_unix);
CREATE TABLE cache (
  path BLOB PRIMARY KEY,
  dev_major INTEGER NOT NULL, dev_minor INTEGER NOT NULL, ino INTEGER NOT NULL, size INTEGER NOT NULL,
  mtime_s INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, ctime_s INTEGER NOT NULL, ctime_ns INTEGER NOT NULL,
  hash_fp TEXT NOT NULL, body_fp TEXT NOT NULL, yara_fp TEXT NOT NULL,
  md5 BLOB, sha1 BLOB, sha256 BLOB,
  findings TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  seen_scan TEXT NOT NULL
);
CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  uid INTEGER NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL
);
"#,
    // v2: `failed` job status + failure_reason (scans rebuilt: SQLite cannot alter a CHECK),
    // `meta` (database creation time, monotonic state sequence) and the sequence triggers.
    r#"
CREATE TABLE scans_v2 (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  started_unix INTEGER NOT NULL,
  completed_at TEXT,
  completed_unix INTEGER,
  status TEXT NOT NULL CHECK (status IN ('running','complete','interrupted','failed')),
  pid INTEGER NOT NULL,
  boot_id TEXT NOT NULL,
  generation TEXT,
  mode TEXT NOT NULL,
  roots TEXT NOT NULL,
  result TEXT,
  exit_code INTEGER,
  files_discovered INTEGER, files_scanned INTEGER, files_cache_hit INTEGER, files_hash_reevaluated INTEGER,
  files_incomplete INTEGER, files_detected INTEGER, findings INTEGER,
  corpus_bytes INTEGER, bytes_read INTEGER, load_ms INTEGER, scan_ms INTEGER, wall_ms INTEGER,
  cpu_ms INTEGER, peak_rss_bytes INTEGER, report_path TEXT,
  failure_reason TEXT
);
INSERT INTO scans_v2 (id, started_at, started_unix, completed_at, completed_unix, status, pid, boot_id, generation, mode, roots,
  result, exit_code, files_discovered, files_scanned, files_cache_hit, files_hash_reevaluated, files_incomplete, files_detected,
  findings, corpus_bytes, bytes_read, load_ms, scan_ms, wall_ms, cpu_ms, peak_rss_bytes, report_path)
SELECT id, started_at, started_unix, completed_at, completed_unix, status, pid, boot_id, generation, mode, roots,
  result, exit_code, files_discovered, files_scanned, files_cache_hit, files_hash_reevaluated, files_incomplete, files_detected,
  findings, corpus_bytes, bytes_read, load_ms, scan_ms, wall_ms, cpu_ms, peak_rss_bytes, report_path FROM scans;
DROP TABLE scans;
ALTER TABLE scans_v2 RENAME TO scans;
CREATE INDEX scans_started ON scans(started_unix);
CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
INSERT INTO meta(key, value) VALUES
  ('created_unix', COALESCE((SELECT CAST(strftime('%s', ts) AS INTEGER) FROM audit ORDER BY id LIMIT 1), CAST(strftime('%s', 'now') AS INTEGER))),
  ('state_seq', 0),
  ('instance', random() & 9007199254740991);
CREATE TRIGGER seq_scans_ins AFTER INSERT ON scans BEGIN UPDATE meta SET value = value + 1 WHERE key = 'state_seq'; END;
CREATE TRIGGER seq_scans_upd AFTER UPDATE ON scans BEGIN UPDATE meta SET value = value + 1 WHERE key = 'state_seq'; END;
CREATE TRIGGER seq_scans_del AFTER DELETE ON scans BEGIN UPDATE meta SET value = value + 1 WHERE key = 'state_seq'; END;
CREATE TRIGGER seq_counters_ins AFTER INSERT ON counters BEGIN UPDATE meta SET value = value + 1 WHERE key = 'state_seq'; END;
CREATE TRIGGER seq_counters_upd AFTER UPDATE ON counters BEGIN UPDATE meta SET value = value + 1 WHERE key = 'state_seq'; END;
CREATE TRIGGER seq_audit_ins AFTER INSERT ON audit BEGIN UPDATE meta SET value = value + 1 WHERE key = 'state_seq'; END;
"#,
    // v3: start time of the job's process (clock ticks after boot), the liveness proof of a
    // `running` record together with boot_id and pid. NULL in records written before v3.
    r#"
ALTER TABLE scans ADD COLUMN proc_start INTEGER;
"#,
    // v4: per-reason incomplete counts, not-unpacked containers and the scan policy of a
    // completed scan (comparison with the previous scan of the same roots and policy).
    // NULL in records written before v4.
    r#"
ALTER TABLE scans ADD COLUMN policy TEXT;
ALTER TABLE scans ADD COLUMN incomplete_by_reason TEXT;
ALTER TABLE scans ADD COLUMN not_unpacked_by_format TEXT;
"#,
    // v5: files with a strong finding of the PHP analysis and no rule match. NULL = not known: the
    // record is older, or the analysis was off. Never 0 for an unknown number.
    r#"
ALTER TABLE scans ADD COLUMN files_suspicious INTEGER;
"#,
    // v6: EICAR test files of the scan. NULL in records written before v6: not looked for.
    r#"
ALTER TABLE scans ADD COLUMN files_test INTEGER;
"#,
    // v7: attempts to update a signature provider ([`updates`]). The lists of
    // values are checked by the program: SQLite cannot change a CHECK.
    r#"
CREATE TABLE feed_updates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider TEXT NOT NULL,
  started_at TEXT NOT NULL,
  started_unix INTEGER NOT NULL,
  completed_at TEXT,
  outcome TEXT,
  reason TEXT,
  mode TEXT NOT NULL,
  databases TEXT,
  content_sha256 TEXT,
  snapshot TEXT,
  generation_before TEXT,
  generation_after TEXT,
  rules_before INTEGER,
  rules_after INTEGER,
  accept_fewer INTEGER NOT NULL,
  pid INTEGER NOT NULL,
  boot_id TEXT NOT NULL,
  proc_start INTEGER
);
CREATE INDEX feed_updates_provider ON feed_updates(provider, id);
CREATE TRIGGER seq_feed_updates_ins AFTER INSERT ON feed_updates BEGIN UPDATE meta SET value = value + 1 WHERE key = 'state_seq'; END;
CREATE TRIGGER seq_feed_updates_upd AFTER UPDATE ON feed_updates BEGIN UPDATE meta SET value = value + 1 WHERE key = 'state_seq'; END;
"#,
    // v8: files with findings that are not malware. NULL = not known (the record is older), never 0.
    r#"
ALTER TABLE scans ADD COLUMN files_other_findings INTEGER;
"#,
    // v9: findings of scans that have no report, saved while they ran (see `stream`). Not derived for
    // older records: for them nothing was saved.
    r#"
CREATE TABLE detections (
  id INTEGER PRIMARY KEY,
  scan_id TEXT NOT NULL,
  path BLOB NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('DETECTED','SUSPICIOUS')),
  result TEXT NOT NULL,
  result_sha256 BLOB NOT NULL
);
CREATE INDEX detections_scan ON detections(scan_id);
"#,
];

/// At most this many earlier completed scans with the same policy are examined when looking
/// for the previous scan of the same roots (bounded read; retention keeps fewer by default).
pub const COMPARABLE_SCAN_WINDOW: i64 = 500;

/// State error. `prerequisite` = the database is usable only after an administrator
/// action or later retry (schema newer than this build, migration pending for a read-only
/// command, or a migration refused under an active scan): exit 3 (D2).
/// `damaged` = the file at the database path is not a usable iMVScan state database
/// (empty, not SQLite, corrupt, or a foreign SQLite file); it is never re-initialised
/// implicitly. Everything else is an operational I/O failure: exit 4 (D2).
#[derive(Debug)]
pub struct StateError {
    pub message: String,
    pub prerequisite: bool,
    pub damaged: bool,
}
impl StateError {
    pub fn io(message: String) -> Self {
        StateError { message, prerequisite: false, damaged: false }
    }
    pub fn prerequisite(message: String) -> Self {
        StateError { message, prerequisite: true, damaged: false }
    }
    /// The database at `path` is damaged: the message names the reason and the manual
    /// recovery step (keep the damaged file under a timestamped name; nothing is deleted).
    pub fn damaged(path: &Path, reason: &str) -> Self {
        StateError { message: damaged_message(path, reason), prerequisite: false, damaged: true }
    }
}
impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl From<rusqlite::Error> for StateError {
    fn from(e: rusqlite::Error) -> Self {
        let damaged = matches!(
            &e,
            rusqlite::Error::SqliteFailure(f, _)
                if matches!(f.code, rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt)
        );
        StateError { message: format!("state database: {e}"), prerequisite: false, damaged }
    }
}

/// What is at the database path, decided before SQLite touches it: an absent database
/// may be created; an empty or non-SQLite file is damaged and is never treated as new.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbFile {
    Absent,
    /// A regular file with an SQLite header (its content is checked when opened).
    Present,
    /// The reason it cannot be a state database.
    Damaged(String),
}

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Classify the file at `path` (reads at most the 16-byte header; never writes). The file
/// is opened once ([`crate::platform::open_regular`]); its type, size and header all come
/// from that descriptor, so a file swapped at `path` meanwhile (for example for a FIFO) is
/// never waited on or read instead.
pub fn inspect(path: &Path) -> Result<DbFile, StateError> {
    let io = |e: std::io::Error| StateError::io(format!("{}: {e}", path.display()));
    let f = match crate::platform::open_regular(path, false) {
        Err(e) if e.is_not_found() => {
            // A write-ahead log without its database must not be replayed onto a new one.
            let wal = wal_file(path);
            return Ok(match std::fs::metadata(&wal) {
                Ok(w) if w.len() > 0 => {
                    DbFile::Damaged(format!("the database file is missing but its write-ahead log {} is not empty", wal.display()))
                }
                _ => DbFile::Absent,
            });
        }
        Err(crate::platform::OpenError::NotRegular(_)) => return Ok(DbFile::Damaged("not a regular file".into())),
        r => r.map_err(|e| io(e.into()))?,
    };
    if f.metadata().map_err(io)?.len() == 0 {
        return Ok(DbFile::Damaged("empty file (0 bytes)".into()));
    }
    let mut head = Vec::with_capacity(SQLITE_MAGIC.len());
    std::io::Read::read_to_end(&mut std::io::Read::take(f, SQLITE_MAGIC.len() as u64), &mut head).map_err(io)?;
    if head != SQLITE_MAGIC {
        return Ok(DbFile::Damaged("file is not a database (no SQLite header)".into()));
    }
    Ok(DbFile::Present)
}

fn wal_file(path: &Path) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push("-wal");
    s.into()
}

fn damaged_message(path: &Path, reason: &str) -> String {
    let p = path.display();
    // 2026-12-13T10:15:00.123Z → 20261213T101500Z
    let ts: String = now().get(..19).unwrap_or_default().chars().filter(|c| *c != '-' && *c != ':').collect();
    format!(
        "{p}: state database is damaged: {reason}. It was left unchanged and is never re-initialised automatically. \
         To start a new, empty database (the history in the damaged file is not carried over), keep the damaged file \
         by renaming it, e.g. `mv '{p}' '{p}.damaged-{ts}Z'` (and any '{p}-wal' and '{p}-shm' likewise); \
         the next stateful command creates a new database"
    )
}

/// Byte cap of the kernel boot id (a 36-character UUID and a newline).
const BOOT_ID_CAP: usize = 64;

/// The kernel boot id, or `""` if it cannot be read. Read through the bounded kernel-file
/// reader: a larger file is refused, never read into memory.
pub fn boot_id() -> String {
    boot_id_from(Path::new("/proc/sys/kernel/random/boot_id"))
}

fn boot_id_from(path: &Path) -> String {
    crate::platform::read_bounded(path, BOOT_ID_CAP).map(|s| s.trim().to_string()).unwrap_or_default()
}

pub fn uid() -> i64 {
    rustix::process::getuid().as_raw() as i64
}

/// Whether the process recorded for a `running` job still runs that job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobLiveness {
    /// Proven: same boot, and the recorded process exists with the recorded start time.
    Running,
    /// Proven not running: the job ended without a record (killed, crashed, power loss).
    Stale(StaleReason),
    /// Neither can be proven (the reason says why); never treated as running OK.
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleReason {
    /// Recorded during an earlier boot.
    PreviousBoot,
    /// No process with the recorded pid exists.
    ProcessGone,
    /// The recorded process has exited (zombie).
    ProcessExited,
    /// A process with the recorded pid exists, but it started at another time: the pid was reused.
    PidReused,
}

impl std::fmt::Display for StaleReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            StaleReason::PreviousBoot => "recorded during an earlier boot",
            StaleReason::ProcessGone => "its process no longer exists",
            StaleReason::ProcessExited => "its process has exited",
            StaleReason::PidReused => "its process id now belongs to another process (different start time)",
        })
    }
}

/// Liveness of the job recorded in `row`, bound to boot id, pid and process start time.
/// Reads only kernel state (`/proc`, and `kill(pid, 0)`, which sends no signal).
pub fn job_liveness(row: &ScanRow) -> JobLiveness {
    process_liveness(&row.boot_id, row.pid, row.proc_start)
}

/// Whether the process recorded with this boot id, pid and start time still runs.
pub fn process_liveness(recorded_boot: &str, pid: i64, proc_start: Option<i64>) -> JobLiveness {
    let boot = boot_id();
    if !boot.is_empty() && !recorded_boot.is_empty() && boot != recorded_boot {
        return JobLiveness::Stale(StaleReason::PreviousBoot);
    }
    let recorded = pid;
    let Some((pid, raw)) =
        u32::try_from(pid).ok().and_then(|p| i32::try_from(p).ok().and_then(rustix::process::Pid::from_raw).map(|raw| (p, raw)))
    else {
        return JobLiveness::Unknown(format!("invalid process id {} recorded", recorded));
    };
    match rustix::process::test_kill_process(raw) {
        Err(rustix::io::Errno::SRCH) => return JobLiveness::Stale(StaleReason::ProcessGone),
        // EPERM: it exists but belongs to another user.
        Ok(()) | Err(rustix::io::Errno::PERM) => {}
        Err(e) => return JobLiveness::Unknown(format!("process {pid}: {e}")),
    }
    let st = match crate::platform::process_stat(pid) {
        Ok(Some(st)) => st,
        Ok(None) => {
            return JobLiveness::Unknown(format!("process {pid} exists but is not visible in /proc (e.g. mounted with hidepid)"));
        }
        Err(e) => return JobLiveness::Unknown(format!("process {pid}: {e}")),
    };
    if st.exited() {
        return JobLiveness::Stale(StaleReason::ProcessExited);
    }
    match proc_start {
        Some(t) if u64::try_from(t).ok() == Some(st.start_ticks) => JobLiveness::Running,
        Some(_) => JobLiveness::Stale(StaleReason::PidReused),
        None => JobLiveness::Unknown(format!(
            "process {pid} exists, but the record has no process start time (written before schema v3), so it cannot be bound to this job"
        )),
    }
}

/// Identity of an at-rest database file, taken before and after an immutable read: a
/// difference means a writer started meanwhile and the read may not be consistent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    /// Length of the write-ahead log, if present: a writer that commits grows it.
    wal: Option<u64>,
}

fn stamp(path: &Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some(Stamp {
        ino: m.ino(),
        size: m.len(),
        mtime: (m.mtime(), m.mtime_nsec()),
        ctime: (m.ctime(), m.ctime_nsec()),
        wal: std::fs::metadata(wal_file(path)).ok().map(|w| w.len()),
    })
}

/// The first of the files a writing connection uses that exists and that this user cannot write:
/// the database, its migration lock, its log and its index. SQLite would open the others and give
/// a missing log and index the mode of a read-only database; every later scan would then fail.
pub fn unwritable(db: &Path) -> Option<StateError> {
    use rustix::fs::{Access, AtFlags, CWD, accessat};
    [db.to_path_buf(), migrate::lock_path(db), wal_file(db), shm_file(db)].into_iter().find_map(|f| {
        match accessat(CWD, &f, Access::READ_OK | Access::WRITE_OK, AtFlags::EACCESS) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => None,
            Err(e) => Some(StateError::io(format!("{} cannot be written by this user: {}", f.display(), std::io::Error::from(e)))),
        }
    })
}

fn shm_file(path: &Path) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push("-shm");
    s.into()
}

/// SQLite URI for `path` with `query` (every byte that is not unreserved is percent-encoded).
fn sqlite_uri(path: &Path, query: &str) -> String {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // `file:///abs` (empty authority) for absolute paths, `file:rel` for relative ones.
    let mut s = String::from(if bytes.first() == Some(&b'/') { "file://" } else { "file:" });
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s.push('?');
    s.push_str(query);
    s
}

/// The write-ahead log and shared-memory index as seen before a read-only open: the length
/// of the `-wal` (if present) and whether a `-shm` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WalLayout {
    wal: Option<u64>,
    shm: bool,
}

fn wal_layout(path: &Path) -> WalLayout {
    WalLayout { wal: std::fs::metadata(wal_file(path)).ok().map(|m| m.len()), shm: shm_file(path).exists() }
}

/// Attempts of [`open_snapshot`] when the log layout changes under it.
const SNAPSHOT_ATTEMPTS: u32 = 5;

/// A connection that never writes: not to the database, its write-ahead log (`-wal`) or its
/// shared-memory index (`-shm`), and it never creates either of them. A plain read-only
/// SQLite connection does all of these in WAL mode (it creates a missing `-wal`/`-shm`,
/// truncates the `-shm` when it is the first user and records read marks in it).
/// * a non-empty `-wal` and a `-shm`: `mode=ro&readonly_shm=1`. The index is mapped
///   read-only; with a live writer it is used read-only, otherwise SQLite rebuilds a private
///   copy from the log in memory. Committed data in the log is seen; nothing is written.
/// * no `-wal`, or an empty one (at rest: every commit is in the database file):
///   `immutable=1`, no locks, the log is not opened. Returns the file's stamp so the caller
///   can detect a writer that started meanwhile.
/// * a non-empty `-wal` without `-shm` (left by an interrupted writer): refused; it cannot be
///   read without creating the index. The next stateful command recovers it.
///
/// The first read happens here. The last writer to close checkpoints, removes the `-shm` and
/// then the `-wal`. A reader that checked the layout before that and reads after it fails with
/// "unable to open database file" (the index it was told to map is gone); one that checks in
/// between sees a `-wal` without `-shm`. Both are transient: a failure is retried with a fresh
/// check when the layout changed meanwhile, and a `-wal` without `-shm` is checked again after
/// a short pause before it is refused (bounded: [`SNAPSHOT_ATTEMPTS`]). In the first window
/// SQLite itself may create an empty `-wal`; an empty log is read as at rest.
fn open_snapshot(path: &Path) -> Result<(Connection, Option<Stamp>), StateError> {
    let mut attempt = 1;
    loop {
        let (r, seen) = open_snapshot_once(path);
        match r {
            Err(e) if attempt < SNAPSHOT_ATTEMPTS => {
                if wal_layout(path) == seen {
                    let log_without_index = seen.wal.is_some_and(|n| n > 0) && !seen.shm;
                    if !log_without_index {
                        return Err(e);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                attempt += 1;
            }
            r => return r,
        }
    }
}

fn open_snapshot_once(path: &Path) -> (Result<(Connection, Option<Stamp>), StateError>, WalLayout) {
    let before = stamp(path);
    let seen = wal_layout(path);
    let r = (|| {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let at_rest = seen.wal.is_none_or(|n| n == 0);
        let uri = if at_rest {
            sqlite_uri(path, "mode=ro&immutable=1")
        } else if seen.shm {
            sqlite_uri(path, "mode=ro&readonly_shm=1")
        } else {
            return Err(StateError::io(format!(
                "{}: the write-ahead log {} has no shared-memory index; a read-only command cannot read it without \
                 creating one (the next stateful command, e.g. `imvscan scan`, recovers it)",
                path.display(),
                wal_file(path).display()
            )));
        };
        crate::platform::failure::fault_point("state_open_snapshot");
        let conn = Connection::open_with_flags(&uri, flags)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // Begin (and end) a first read here, so that a log removed meanwhile fails now.
        conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))?;
        Ok((conn, if at_rest { before } else { None }))
    })();
    (r, seen)
}

/// `true` unless `s` is the stamp of an at-rest snapshot and the file changed since.
fn unchanged(path: &Path, s: Option<&Stamp>) -> bool {
    s.is_none_or(|s| stamp(path).as_ref() == Some(s))
}

/// A job whose process died, now recorded as `interrupted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    pub id: String,
    /// Files with findings that it had saved ([`Db::saved_findings`]).
    pub saved: u64,
}

/// Result of the read-only integrity check (`db check`).
#[derive(Debug)]
pub struct IntegrityCheck {
    /// `["ok"]`, or the problems found.
    pub problems: Vec<String>,
    /// Set when the file is not a usable state database (it is never re-initialised).
    pub damaged: Option<StateError>,
}

impl IntegrityCheck {
    pub fn ok(&self) -> bool {
        self.damaged.is_none() && self.problems == ["ok"]
    }
}

/// `PRAGMA integrity_check` plus the identity check of the file at `path` (a foreign SQLite
/// file is damaged), strictly read-only: nothing is created, written or recorded. A check of
/// an at-rest database that a writer changed meanwhile is repeated.
pub fn integrity_check(path: &Path, gate: &Gate) -> Result<IntegrityCheck, StateError> {
    if let DbFile::Damaged(reason) = inspect(path)? {
        return Ok(IntegrityCheck { problems: vec![reason.clone()], damaged: Some(StateError::damaged(path, &reason)) });
    }
    let failed =
        |e: StateError| IntegrityCheck { damaged: e.damaged.then(|| StateError::damaged(path, &e.message)), problems: vec![e.message] };
    let mut attempts = 0;
    loop {
        attempts += 1;
        let (mut conn, st) = match open_snapshot(path) {
            Ok(x) => x,
            Err(e) => return Ok(failed(e)),
        };
        let r = check_identity(path, &mut conn, gate).unwrap_or_else(failed);
        if attempts >= 3 || unchanged(path, st.as_ref()) {
            return Ok(r);
        }
    }
}

/// So many steps of SQLite between two looks at the governor, about 1 MiB of a check.
const CHECK_STEPS: i32 = 256;
/// A check that stands still keeps its view of the database, and the WAL file of others grows meanwhile. At this growth it ends.
const WAL_GROWTH: u64 = 64 << 20;

/// A long check on this connection stands still when its job does, and ends when the job must. Without a job nothing changes.
fn govern_check(path: &Path, conn: &mut Connection, gate: &Gate) -> Result<(), StateError> {
    let Some(mut steps) = gate.steps() else { return Ok(()) };
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let size = move || std::fs::symlink_metadata(&wal).map_or(0, |m| m.len());
    let most = size().saturating_add(WAL_GROWTH);
    // True ends the statement with an error.
    conn.progress_handler(CHECK_STEPS, Some(move || !steps.next(|| size() <= most)))?;
    Ok(())
}

fn check_identity(path: &Path, conn: &mut Connection, gate: &Gate) -> Result<IntegrityCheck, StateError> {
    govern_check(path, conn, gate)?;
    let mut st = conn.prepare("PRAGMA integrity_check")?;
    let problems: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    if problems == ["ok"] {
        let v: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let objects: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))?;
        if v == 0 && objects > 0 {
            let reason = foreign_file(objects);
            return Ok(IntegrityCheck { damaged: Some(StateError::damaged(path, &reason)), problems: vec![reason] });
        }
    }
    Ok(IntegrityCheck { problems, damaged: None })
}

/// The message of a database with an older schema seen by a read-only command.
pub fn migration_pending(path: &Path, v: i64) -> String {
    format!(
        "{}: migration pending: schema version {v}, this build uses {DB_SCHEMA_VERSION}. It is migrated automatically, \
         after a backup, by the next writing command (e.g. `imvscan scan`) or by `imvscan db migrate`; read-only commands \
         do not migrate it",
        path.display()
    )
}

fn foreign_file(objects: i64) -> String {
    format!("SQLite file with {objects} schema object(s) but no iMVScan schema version")
}

pub struct Db {
    pub conn: Connection,
    /// Writing handles: the shared migration lock (`<db>.lock`), held for the handle's lifetime.
    lock: Option<std::fs::File>,
    /// The migration this open performed, if any.
    pub migration: Option<migrate::Migration>,
    /// Set for an immutable (at-rest) read-only handle: the database file and its stamp at open.
    snapshot: Option<(std::path::PathBuf, Stamp)>,
}

#[derive(Debug, Serialize)]
pub struct DbInfo {
    pub path: String,
    pub schema_version: i64,
    pub supported_schema_version: i64,
    pub size_bytes: u64,
    pub scans: i64,
    pub cache_entries: i64,
    pub audit_events: i64,
}

const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn tune(c: &Connection) -> Result<(), StateError> {
    c.busy_timeout(BUSY_TIMEOUT)?;
    // P3-SC-03: switching a new database to WAL needs an exclusive lock, and SQLite reports
    // SQLITE_BUSY for it without running the busy handler: concurrent first opens retry
    // within the busy timeout instead of failing with "database is locked".
    let t0 = std::time::Instant::now();
    let mode = loop {
        match c.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get::<_, String>(0)) {
            Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::DatabaseBusy && t0.elapsed() < BUSY_TIMEOUT => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => break r?,
        }
    };
    // Where WAL is not possible SQLite keeps the old mode and reports no error. Readers without locks rely on WAL (`open_snapshot`).
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StateError::prerequisite(format!(
            "the state database cannot be used here: SQLite could not switch it to WAL, its journal mode is still {mode}. \
             Use a state directory on a local disk, or scan without a history (state.enabled = false)"
        )));
    }
    c.pragma_update(None, "synchronous", "FULL")?;
    c.pragma_update(None, "foreign_keys", "ON")?;
    Ok(())
}

impl Db {
    /// Open (creating a new database at the current schema if absent). Refuses newer
    /// schemas, and older ones unless `migrate` is true. A file that is present but empty,
    /// not SQLite, corrupt or foreign is `damaged`: refused, left unchanged, never re-initialised.
    pub fn open(path: &Path) -> Result<Db, StateError> {
        if let Some(dir) = path.parent() {
            refuse_network(dir)?;
            ensure_state_dir(dir)?;
        }
        match inspect(path)? {
            DbFile::Damaged(reason) => return Err(StateError::damaged(path, &reason)),
            DbFile::Absent => create_new(path)?,
            DbFile::Present => {}
        }
        // A writing handle holds the migration lock shared: no migration runs under it.
        let lock = migrate::open_lock(path)?;
        let busy = || {
            StateError::prerequisite(format!(
                "{}: a schema migration of the state database is in progress (lock {} held); try again when it has finished",
                path.display(),
                migrate::lock_path(path).display()
            ))
        };
        if !migrate::lock_within(&lock, false, migrate::DEFAULT_LOCK_WAIT)? {
            return Err(busy());
        }
        let v: i64 = {
            let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
            c.busy_timeout(BUSY_TIMEOUT)?;
            c.pragma_query_value(None, "user_version", |r| r.get(0))?
        };
        let mut migration = None;
        if v > 0 && v < DB_SCHEMA_VERSION {
            // Automatic migration (ADR-059 rev.): exclusive, with backup and validation.
            migrate::unlock(&lock);
            migration = migrate::migrate_file(path, &migrate::MigrateOptions::default())?;
            if !migrate::lock_within(&lock, false, migrate::DEFAULT_LOCK_WAIT)? {
                return Err(busy());
            }
        }
        let mut db = Self::open_existing(path).map_err(|e| if e.damaged { StateError::damaged(path, &e.message) } else { e })?;
        db.lock = Some(lock);
        db.migration = migration;
        Ok(db)
    }

    fn open_existing(path: &Path) -> Result<Db, StateError> {
        // Never SQLITE_OPEN_CREATE here: a file removed meanwhile is an error, not a new database.
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        // Identify the file before changing anything in it (journal mode, schema).
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let v: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if v > DB_SCHEMA_VERSION {
            return Err(migrate::newer_schema_error(path, v));
        }
        if v == 0 {
            // An SQLite file without a schema version: an empty one (an older build stopped
            // between creating and initialising it) holds no history and is initialised; one
            // with any content is not an iMVScan state database.
            let objects: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))?;
            if objects > 0 {
                return Err(StateError { message: foreign_file(objects), prerequisite: false, damaged: true });
            }
        }
        if v > 0 && v < DB_SCHEMA_VERSION {
            // Changed back meanwhile (a restore): never migrated without the safe routine.
            return Err(StateError::prerequisite(format!(
                "{}: migration pending: schema version {v}, this build uses {DB_SCHEMA_VERSION}; run `imvscan db migrate`",
                path.display()
            )));
        }
        tune(&conn)?;
        let mut db = Db { conn, snapshot: None, lock: None, migration: None };
        if v == 0 {
            db.migrate_from(0)?;
        }
        Ok(db)
    }

    /// Read-only handle for report/status/health/doctor/metrics commands (G-03): never
    /// creates or writes any file (see `open_snapshot`), changes journal mode or permissions,
    /// or migrates. Schema must match exactly. A database at rest is read as an immutable
    /// file: [`Db::unchanged`] tells whether a writer changed it during the read.
    pub fn open_read(path: &Path) -> Result<Db, StateError> {
        if let DbFile::Damaged(reason) = inspect(path)? {
            return Err(StateError::damaged(path, &reason));
        }
        let (conn, st) = open_snapshot(path).map_err(|e| if e.damaged { StateError::damaged(path, &e.message) } else { e })?;
        let v: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if v > DB_SCHEMA_VERSION {
            return Err(migrate::newer_schema_error(path, v));
        }
        if v < DB_SCHEMA_VERSION {
            // Read-only commands never migrate.
            return Err(StateError::prerequisite(migration_pending(path, v)));
        }
        Ok(Db { conn, snapshot: st.map(|s| (path.to_path_buf(), s)), lock: None, migration: None })
    }

    /// `false` only for an at-rest read-only handle whose database file changed since it was
    /// opened (a writer started and checkpointed): what was read may not be consistent.
    pub fn unchanged(&self) -> bool {
        self.snapshot.as_ref().is_none_or(|(p, s)| unchanged(p, Some(s)))
    }

    /// Read-only connection for scan workers (cache lookups).
    pub fn open_readonly(path: &Path) -> Result<Connection, StateError> {
        let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        c.busy_timeout(std::time::Duration::from_secs(30))?;
        Ok(c)
    }

    /// `_unlocked`: the version read before the write lock (informational; re-read under the lock).
    fn migrate_from(&mut self, _unlocked: i64) -> Result<(), StateError> {
        // P3-SC-02: two processes opening a fresh database concurrently both read version 0.
        // Take the write lock first and re-read the version under it; the loser of the race
        // then sees the migrated schema instead of failing with "table already exists".
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if cur >= DB_SCHEMA_VERSION {
            return Ok(());
        }
        let from = cur;
        for (i, m) in MIGRATIONS.iter().enumerate().skip(from as usize) {
            tx.execute_batch(m)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        }
        tx.execute(
            "INSERT INTO audit(ts, uid, action, detail) VALUES (?1, ?2, 'db_migrate', ?3)",
            params![now(), uid(), format!("{{\"from\":{from},\"to\":{DB_SCHEMA_VERSION}}}")],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn audit(&self, action: &str, detail: &serde_json::Value) -> Result<(), StateError> {
        self.conn.execute(
            "INSERT INTO audit(ts, uid, action, detail) VALUES (?1, ?2, ?3, ?4)",
            params![now(), uid(), action, detail.to_string()],
        )?;
        Ok(())
    }

    /// Mark the jobs proven stale by [`job_liveness`] (earlier boot, process gone or exited,
    /// pid reused) as interrupted. A job whose liveness cannot be proven either way is left
    /// `running`. Returns the ids recovered.
    /// The findings that such a job had saved are counted in the same transaction.
    pub fn recover_interrupted(&mut self) -> Result<Vec<Recovered>, StateError> {
        let stale: Vec<(String, StaleReason)> = self
            .running_scans()?
            .into_iter()
            .filter_map(|r| match job_liveness(&r) {
                JobLiveness::Stale(why) => Some((r.id, why)),
                _ => None,
            })
            .collect();
        if stale.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut recovered = Vec::new();
        for (id, why) in stale {
            // G-05: a concurrent recovery may already have changed this row; count only our change.
            if tx.execute("UPDATE scans SET status = 'interrupted' WHERE id = ?1 AND status = 'running'", params![id])? == 0 {
                continue;
            }
            bump(&tx, "scans_interrupted_total", 1)?;
            let saved = stream::settle(&tx, &id)?;
            let detail = serde_json::json!({ "scan_id": id, "reason": why.to_string(), "files_with_saved_findings": saved });
            tx.execute(
                "INSERT INTO audit(ts, uid, action, detail) VALUES (?1, ?2, 'scan_interrupted_recovered', ?3)",
                params![now(), uid(), detail.to_string()],
            )?;
            recovered.push(Recovered { id, saved });
        }
        tx.commit()?;
        Ok(recovered)
    }

    /// Jobs recorded as `running`, newest first.
    pub fn running_scans(&self) -> Result<Vec<ScanRow>, StateError> {
        let mut st = self.conn.prepare("SELECT * FROM scans WHERE status = 'running' ORDER BY started_unix DESC, id DESC")?;
        let v = st.query_map([], ScanRow::from_row)?.collect::<Result<_, _>>()?;
        Ok(v)
    }

    /// A job that began (`running`) and then ended with a configuration or internal error
    /// becomes `failed` with a reason and its exit code (never `complete`, never left
    /// `running`). Counts `scans_failed_total` only if this call changed the row.
    /// Returns whether it did. A detection is never a failure: completed jobs are not touched.
    pub fn fail_scan(&mut self, id: &str, reason: &str, exit_code: i32) -> Result<bool, StateError> {
        let tx = self.conn.transaction()?;
        let n = tx.execute(
            "UPDATE scans SET status = 'failed', completed_at = ?2, completed_unix = ?3, exit_code = ?4, failure_reason = ?5 \
             WHERE id = ?1 AND status = 'running'",
            params![id, now(), jobs::unix_now(), exit_code, reason],
        )?;
        if n == 1 {
            bump(&tx, "scans_failed_total", 1)?;
            let saved = stream::settle(&tx, id)?;
            tx.execute(
                "INSERT INTO audit(ts, uid, action, detail) VALUES (?1, ?2, 'scan_failed', ?3)",
                params![
                    now(),
                    uid(),
                    serde_json::json!({ "scan_id": id, "exit_code": exit_code, "reason": reason, "files_with_saved_findings": saved })
                        .to_string()
                ],
            )?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    /// Value from the v2 `meta` table (`created_unix`, `state_seq`).
    pub fn meta(&self, key: &str) -> Result<Option<i64>, StateError> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0)).optional()?)
    }

    /// Sets one number of the table `meta`.
    pub(crate) fn set_meta(&self, key: &str, value: i64) -> Result<(), StateError> {
        self.conn.execute("INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2", params![key, value])?;
        Ok(())
    }

    /// The highest id of the audit table; 0: it is empty.
    pub(crate) fn newest_audit_id(&self) -> Result<i64, StateError> {
        Ok(self.conn.query_row("SELECT COALESCE(MAX(id), 0) FROM audit", [], |r| r.get(0))?)
    }

    /// Id, action and detail of every audit row after `id`, oldest first.
    pub(crate) fn audit_after(&self, id: i64) -> Result<Vec<(i64, String, String)>, StateError> {
        let mut st = self.conn.prepare("SELECT id, action, detail FROM audit WHERE id > ?1 ORDER BY id")?;
        let rows = st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest completed scan: its id, end and report.
    pub(crate) fn newest_complete(&self) -> Result<Option<(String, i64, Option<String>)>, StateError> {
        let sql = "SELECT id, COALESCE(completed_unix, started_unix), report_path FROM scans WHERE status = 'complete' \
                   ORDER BY started_unix DESC, id DESC LIMIT 1";
        Ok(self.conn.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?)
    }

    /// Run `f` inside one read transaction, so every value it reads (including `state_seq`)
    /// comes from the same committed database state, even while another process writes.
    pub fn read_consistent<T>(&self, f: impl FnOnce(&Db) -> T) -> Result<T, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        // A deferred transaction takes its read snapshot at the first SELECT: take it now.
        let _: i64 = tx.query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))?;
        let out = f(self);
        drop(tx); // read-only: rollback == release the snapshot
        Ok(out)
    }

    /// Most recently completed scan with complete file coverage, clean or detected: the SQL form
    /// of [`ScanRow::file_coverage`] = COMPLETE (a unit test compares the two).
    pub fn last_fully_covered_scan(&self) -> Result<Option<ScanRow>, StateError> {
        Ok(self
            .conn
            .query_row(
                "SELECT * FROM scans WHERE status = 'complete' AND result IS NOT NULL \
                 AND files_incomplete = 0 ORDER BY completed_unix DESC, id DESC LIMIT 1",
                [],
                ScanRow::from_row,
            )
            .optional()?)
    }

    /// Most recent job that is no longer running (complete, failed or interrupted).
    pub fn last_finished_scan(&self) -> Result<Option<ScanRow>, StateError> {
        Ok(self
            .conn
            .query_row("SELECT * FROM scans WHERE status != 'running' ORDER BY started_unix DESC, id DESC LIMIT 1", [], ScanRow::from_row)
            .optional()?)
    }

    pub fn begin_scan(
        &mut self,
        id: &str,
        started_at: &str,
        started_unix: i64,
        generation: Option<&str>,
        mode: &str,
        roots: &[String],
    ) -> Result<(), StateError> {
        let pid = std::process::id();
        // The liveness proof of this record (with boot_id and pid). NULL if /proc is not
        // available: the job can then never be proven running by another process.
        let proc_start = crate::platform::process_stat(pid).ok().flatten().and_then(|s| i64::try_from(s.start_ticks).ok());
        self.conn.execute(
            "INSERT INTO scans(id, started_at, started_unix, status, pid, boot_id, proc_start, generation, mode, roots) \
             VALUES (?1, ?2, ?3, 'running', ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id,
                started_at,
                started_unix,
                pid as i64,
                boot_id(),
                proc_start,
                generation,
                mode,
                serde_json::to_string(roots).unwrap()
            ],
        )?;
        Ok(())
    }

    pub fn info(&self, path: &Path) -> Result<DbInfo, StateError> {
        let count =
            |t: &str| -> Result<i64, StateError> { Ok(self.conn.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))?) };
        Ok(DbInfo {
            path: path.display().to_string(),
            schema_version: self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?,
            supported_schema_version: DB_SCHEMA_VERSION,
            size_bytes: std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
            scans: count("scans")?,
            cache_entries: count("cache")?,
            audit_events: count("audit")?,
        })
    }

    /// A value of the table `meta`.
    pub(super) fn meta_text(&self, key: &str) -> Result<Option<String>, StateError> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub(super) fn set_meta_text(&self, key: &str, value: &str) -> Result<(), StateError> {
        let sql = "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value";
        self.conn.execute(sql, params![key, value])?;
        Ok(())
    }

    /// From now on long statements of this handle stand still when the job does.
    pub fn governed(&mut self, gate: &Gate) -> Result<(), StateError> {
        let path = self.conn.path().map(PathBuf::from);
        path.map_or(Ok(()), |p| govern_check(&p, &mut self.conn, gate))
    }

    /// `PRAGMA quick_check` (structure) — `ok` or the list of problems.
    pub fn quick_check(&self) -> Result<Vec<String>, StateError> {
        let mut st = self.conn.prepare("PRAGMA quick_check")?;
        let v: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok(v)
    }

    pub fn counters(&self) -> Result<std::collections::BTreeMap<String, i64>, StateError> {
        let mut st = self.conn.prepare("SELECT name, value FROM counters ORDER BY name")?;
        let m = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        Ok(m)
    }

    /// The previous comparable scan of `row`: the most recent `complete` scan that started
    /// before it with the same roots (as a set) and the same recorded policy, and that has
    /// per-reason counts (schema v4). `None` when `row` has no policy recorded (written before
    /// v4) or no such scan exists among the [`COMPARABLE_SCAN_WINDOW`] most recent earlier
    /// scans with that policy.
    pub fn previous_comparable_scan(&self, row: &ScanRow) -> Result<Option<ScanRow>, StateError> {
        let Some(policy) = row.policy.as_deref() else { return Ok(None) };
        self.comparable_scan_before(policy, &row.roots, row.started_unix, &row.id)
    }

    /// The same for a scan that is described by its values, before it is recorded as complete.
    pub fn comparable_scan_before(&self, policy: &str, roots: &[String], started: i64, id: &str) -> Result<Option<ScanRow>, StateError> {
        let mut roots = roots.to_vec();
        roots.sort();
        let mut st = self.conn.prepare(
            "SELECT * FROM scans WHERE status = 'complete' AND policy = ?1 AND incomplete_by_reason IS NOT NULL \
             AND (started_unix < ?2 OR (started_unix = ?2 AND id < ?3)) ORDER BY started_unix DESC, id DESC LIMIT ?4",
        )?;
        let mut rows = st.query(params![policy, started, id, COMPARABLE_SCAN_WINDOW])?;
        while let Some(r) = rows.next()? {
            let r = ScanRow::from_row(r)?;
            let mut rr = r.roots.clone();
            rr.sort();
            if rr == roots {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    pub fn last_scan(&self, complete_only: bool) -> Result<Option<ScanRow>, StateError> {
        let q = if complete_only {
            "SELECT * FROM scans WHERE status = 'complete' ORDER BY started_unix DESC, id DESC LIMIT 1"
        } else {
            "SELECT * FROM scans ORDER BY started_unix DESC, id DESC LIMIT 1"
        };
        Ok(self.conn.query_row(q, [], ScanRow::from_row).optional()?)
    }

    pub fn scans_since(&self, since_unix: i64) -> Result<Vec<ScanRow>, StateError> {
        let mut st = self.conn.prepare("SELECT * FROM scans WHERE started_unix >= ?1 ORDER BY started_unix DESC, id DESC")?;
        let v = st.query_map(params![since_unix], ScanRow::from_row)?.collect::<Result<_, _>>()?;
        Ok(v)
    }

    pub fn scan(&self, id: &str) -> Result<Option<ScanRow>, StateError> {
        Ok(self.conn.query_row("SELECT * FROM scans WHERE id = ?1", params![id], ScanRow::from_row).optional()?)
    }

    pub fn last_audit(&self, action: &str) -> Result<Option<(String, String)>, StateError> {
        Ok(self
            .conn
            .query_row("SELECT ts, detail FROM audit WHERE action = ?1 ORDER BY id DESC LIMIT 1", params![action], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }

    /// Retention: remove scan records (and their report files) older than `days` or beyond
    /// `max_reports`. Counters are never modified (ADR-046). Returns removed report paths.
    /// The newest completed scan stays, however old it is: the last one by its time and the last one that was recorded, because a clock
    /// that was wrong can make these two different scans.
    pub fn apply_retention(&mut self, now_unix: i64, days: u32, max_reports: u32) -> Result<Vec<String>, StateError> {
        let cutoff = now_unix - days as i64 * 86_400;
        postponed::settle(self)?;
        // P3-SC-04: read-then-write; a deferred transaction fails with SQLITE_BUSY (stale WAL snapshot,
        // no busy handler) when another scan commits in between. Take the write lock up front.
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut removed = Vec::new();
        {
            let mut st = tx.prepare(
                "SELECT id, report_path FROM scans WHERE status != 'running' AND (started_unix < ?1 OR id NOT IN \
                 (SELECT id FROM scans ORDER BY started_unix DESC, id DESC LIMIT ?2)) \
                 AND id NOT IN (SELECT id FROM scans WHERE status = 'complete' ORDER BY started_unix DESC, id DESC LIMIT 1) \
                 AND id NOT IN (SELECT id FROM scans WHERE status = 'complete' ORDER BY rowid DESC LIMIT 1)",
            )?;
            let rows: Vec<(String, Option<String>)> =
                st.query_map(params![cutoff, max_reports], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
            for (id, rp) in rows {
                tx.execute("DELETE FROM scans WHERE id = ?1", params![id])?;
                stream::forget(&tx, &id)?;
                if let Some(p) = rp {
                    removed.push(p);
                }
            }
        }
        if !removed.is_empty() {
            tx.execute(
                "INSERT INTO audit(ts, uid, action, detail) VALUES (?1, ?2, 'retention', ?3)",
                params![
                    now(),
                    uid(),
                    serde_json::json!({ "scan_records_removed": removed.len(), "retention_days": days, "max_reports": max_reports })
                        .to_string()
                ],
            )?;
        }
        tx.commit()?;
        Ok(removed)
    }
}

/// The state directory is not used when any user could replace the database, whatever the user of
/// this process and also with the sticky bit (also asked by `doctor`).
pub fn refuse_world_writable(dir: &Path, mode: u32) -> Result<(), StateError> {
    if mode & 0o002 == 0 {
        return Ok(());
    }
    Err(StateError::prerequisite(format!(
        "{}: the state directory is world-writable (mode {mode:04o}); it is left unchanged and not used. \
         Make it private (for example `chmod 0700`), then retry",
        dir.display()
    )))
}

/// The state database is not used on a network filesystem: WAL needs memory that all its processes share, so it does not work between
/// machines, and locks there are not reliable. Asked before anything is created or written (also by `doctor`). Reading stays possible.
pub fn refuse_network(dir: &Path) -> Result<(), StateError> {
    // Test hook: a network filesystem without a mount.
    let fault = crate::platform::failure::fault_error("state_on_network").then(|| "nfs".to_string());
    let Some(fs) = fault.or_else(|| crate::filesystem::walker::network_storage(dir)) else { return Ok(()) };
    Err(StateError::prerequisite(format!(
        "{} is on a network file system ({fs}): the state database is not safe there, and nothing was changed. \
         Use a local directory (without root rights: set XDG_STATE_HOME), or scan without a history: state.enabled = false",
        dir.display()
    )))
}

/// Create the database directory (and its parents) without following symlinks, checked
/// against the trust rules. A directory created here is made private (0700, on its
/// descriptor, whatever the umask). A directory that already existed is used as it is: its
/// mode and owner are never changed (an administrator may have created it with another
/// mode). An unsafe one is refused, never repaired: an untrusted path (for root, also a
/// group- or world-writable one), and for any user a world-writable state directory
/// (anyone could replace the database), are prerequisite errors (the command is refused
/// before any write).
fn ensure_state_dir(dir: &Path) -> Result<(), StateError> {
    let policy = crate::platform::paths::TrustPolicy::for_process();
    let d = crate::platform::ensure_app_dir(dir, 0o700, &policy).map_err(|e| match e {
        crate::platform::DirError::Untrusted(u) => StateError::prerequisite(u.to_string()),
        e => StateError::io(e.to_string()),
    })?;
    if !d.created() {
        let st = rustix::fs::fstat(d.fd()).map_err(|e| StateError::io(format!("{}: {e}", dir.display())))?;
        refuse_world_writable(dir, st.st_mode & 0o7777)?;
    }
    d.set_mode_if_created(0o700).map_err(|e| StateError::io(format!("{}: {e}", dir.display())))?;
    Ok(())
}

/// Create a new database at `path` atomically: it is built and initialised under a
/// temporary name in the same directory, then linked into place only if nothing exists
/// there. The database path therefore never holds a partially initialised file, so an
/// empty file found there is always damage, never "new". Losing a concurrent creation
/// race is not an error (the winner's complete database is used).
fn create_new(path: &Path) -> Result<(), StateError> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let tmp = dir.join(format!(".{name}.new-{}-{nanos}", std::process::id()));
    let io = |e: std::io::Error| StateError::io(format!("{}: {e}", path.display()));
    let build = || -> Result<(), StateError> {
        // The temporary file is created here, exclusively (never through a symlink) and
        // with its final mode 0600; SQLite then opens that empty file without creating one.
        drop(std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(io)?);
        let conn = Connection::open_with_flags(&tmp, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let mut db = Db { conn, snapshot: None, lock: None, migration: None };
        db.migrate_from(0)?;
        db.conn.close().map_err(|(_, e)| StateError::from(e))?;
        Ok(())
    };
    let linked = build().and_then(|_| match std::fs::hard_link(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        // Filesystems without hard links: rename that refuses to replace an existing file.
        Err(_) => match rustix::fs::renameat_with(rustix::fs::CWD, &tmp, rustix::fs::CWD, path, rustix::fs::RenameFlags::NOREPLACE) {
            Ok(()) => Ok(()),
            Err(rustix::io::Errno::EXIST) => Ok(()),
            Err(e) => Err(io(e.into())),
        },
    });
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(dir.join(format!(".{name}.new-{}-{nanos}-journal", std::process::id())));
    linked?;
    crate::platform::sync_dir(dir).map_err(io)
}

pub fn bump(c: &Connection, name: &str, by: i64) -> Result<(), StateError> {
    c.execute("INSERT INTO counters(name, value) VALUES (?1, ?2) ON CONFLICT(name) DO UPDATE SET value = value + ?2", params![name, by])?;
    Ok(())
}

pub fn now() -> String {
    crate::platform::rfc3339_utc(std::time::SystemTime::now())
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanRow {
    pub id: String,
    pub started_at: String,
    pub started_unix: i64,
    pub completed_at: Option<String>,
    pub status: String,
    pub generation: Option<String>,
    pub mode: String,
    pub roots: Vec<String>,
    pub result: Option<String>,
    pub exit_code: Option<i64>,
    pub files_discovered: Option<i64>,
    pub files_scanned: Option<i64>,
    pub files_cache_hit: Option<i64>,
    pub files_hash_reevaluated: Option<i64>,
    pub files_incomplete: Option<i64>,
    pub files_detected: Option<i64>,
    /// Schema v5; `None`: not known (older record, or a scan without the PHP analysis).
    pub files_suspicious: Option<i64>,
    /// Schema v6; `None`: not looked for (older record).
    pub files_test: Option<i64>,
    /// Schema v8; `None`: not known (older record). These files are not malware.
    pub files_other_findings: Option<i64>,
    pub findings: Option<i64>,
    pub corpus_bytes: Option<i64>,
    pub bytes_read: Option<i64>,
    pub load_ms: Option<i64>,
    pub scan_ms: Option<i64>,
    pub wall_ms: Option<i64>,
    pub cpu_ms: Option<i64>,
    pub peak_rss_bytes: Option<i64>,
    pub report_path: Option<String>,
    /// `failed` jobs only (schema v2): configuration or internal error that ended the job.
    pub failure_reason: Option<String>,
    /// Process identity of the job, its liveness proof ([`job_liveness`]); not part of the CLI output.
    #[serde(skip)]
    pub pid: i64,
    #[serde(skip)]
    pub boot_id: String,
    /// Schema v3; `None` in records written before.
    #[serde(skip)]
    pub proc_start: Option<i64>,
    /// Schema v4, completed scans: coverage-relevant scan policy (comparison key with the roots).
    #[serde(skip)]
    pub policy: Option<String>,
    /// Schema v4, completed scans: incomplete files per reason (`model::INCOMPLETE_REASONS`).
    #[serde(skip)]
    pub incomplete_by_reason: Option<std::collections::BTreeMap<String, u64>>,
    /// Schema v4, completed scans: not-unpacked containers per format (not incomplete).
    #[serde(skip)]
    pub not_unpacked_by_format: Option<std::collections::BTreeMap<String, u64>>,
}

/// A column added after schema v1: NULL when the record comes from an older schema (the
/// migration routine reads records before migrating, e.g. to find running jobs).
fn opt_col<T: rusqlite::types::FromSql>(r: &rusqlite::Row<'_>, name: &str) -> rusqlite::Result<Option<T>> {
    match r.get(name) {
        Err(rusqlite::Error::InvalidColumnName(_)) => Ok(None),
        x => x,
    }
}

/// A recorded JSON count map; an unreadable value is treated as not recorded.
fn json_map(v: Option<String>) -> Option<std::collections::BTreeMap<String, u64>> {
    v.and_then(|s| serde_json::from_str(&s).ok())
}

impl ScanRow {
    /// File coverage of the recorded scan, independent of its verdict: a DETECTED scan with
    /// incomplete files is PARTIAL. A job without a result, or a record without the number of
    /// incomplete files, is UNKNOWN, never COMPLETE. INCOMPLETE with no file incomplete is a
    /// duplicate analysis that could not finish: the files themselves are covered.
    pub fn file_coverage(&self) -> &'static str {
        use crate::reporting::{FILE_COVERAGE_PARTIAL, FILE_COVERAGE_UNKNOWN, file_coverage};
        match (self.status.as_str(), self.result.as_deref(), self.files_incomplete) {
            ("interrupted", _, _) | ("complete", Some("INCOMPLETE"), None) => FILE_COVERAGE_PARTIAL,
            ("complete", Some(_), Some(n)) => file_coverage(n.unsigned_abs(), false),
            _ => FILE_COVERAGE_UNKNOWN,
        }
    }

    fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ScanRow> {
        let roots: String = r.get("roots")?;
        Ok(ScanRow {
            id: r.get("id")?,
            started_at: r.get("started_at")?,
            started_unix: r.get("started_unix")?,
            completed_at: r.get("completed_at")?,
            status: r.get("status")?,
            generation: r.get("generation")?,
            mode: r.get("mode")?,
            roots: serde_json::from_str(&roots).unwrap_or_default(),
            result: r.get("result")?,
            exit_code: r.get("exit_code")?,
            files_discovered: r.get("files_discovered")?,
            files_scanned: r.get("files_scanned")?,
            files_cache_hit: r.get("files_cache_hit")?,
            files_hash_reevaluated: r.get("files_hash_reevaluated")?,
            files_incomplete: r.get("files_incomplete")?,
            files_detected: r.get("files_detected")?,
            files_suspicious: opt_col(r, "files_suspicious")?,
            files_test: opt_col(r, "files_test")?,
            files_other_findings: opt_col(r, "files_other_findings")?,
            findings: r.get("findings")?,
            corpus_bytes: r.get("corpus_bytes")?,
            bytes_read: r.get("bytes_read")?,
            load_ms: r.get("load_ms")?,
            scan_ms: r.get("scan_ms")?,
            wall_ms: r.get("wall_ms")?,
            cpu_ms: r.get("cpu_ms")?,
            peak_rss_bytes: r.get("peak_rss_bytes")?,
            report_path: r.get("report_path")?,
            failure_reason: opt_col(r, "failure_reason")?,
            pid: r.get("pid")?,
            boot_id: r.get("boot_id")?,
            proc_start: opt_col(r, "proc_start")?,
            policy: opt_col(r, "policy")?,
            incomplete_by_reason: json_map(opt_col(r, "incomplete_by_reason")?),
            not_unpacked_by_format: json_map(opt_col(r, "not_unpacked_by_format")?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    /// Verdict and coverage are independent: over every combination, a record counts as fully
    /// covered only when the job completed with a result and no file incomplete, and the query
    /// and the predicate agree.
    #[test]
    fn full_coverage_query_and_predicate_agree_for_every_record() {
        let dir = PrivateDir::new("cov");
        let db = Db::open(&dir.join("db/state.sqlite")).unwrap();
        let mut full = Vec::new();
        for status in ["running", "complete", "interrupted", "failed"] {
            for result in [None, Some("COMPLETE_NO_MATCH"), Some("DETECTED"), Some("INCOMPLETE")] {
                for incomplete in [None, Some(0), Some(3)] {
                    db.conn.execute("DELETE FROM scans", []).unwrap();
                    db.conn
                        .execute(
                            "INSERT INTO scans(id, started_at, started_unix, completed_at, completed_unix, status, pid, boot_id, mode, roots, \
                             result, files_incomplete) VALUES ('S', 'a', 1, 'b', 2, ?1, 1, 'b', 'portable', '[]', ?2, ?3)",
                            params![status, result, incomplete],
                        )
                        .unwrap();
                    let row = db.scan("S").unwrap().unwrap();
                    let what = format!("{status} {} {incomplete:?}", result.unwrap_or("-"));
                    let covered = db.last_fully_covered_scan().unwrap().is_some();
                    assert_eq!(covered, row.file_coverage() == crate::reporting::FILE_COVERAGE_COMPLETE, "{what}");
                    if covered {
                        full.push(what);
                    }
                }
            }
        }
        assert_eq!(full, ["complete COMPLETE_NO_MATCH Some(0)", "complete DETECTED Some(0)", "complete INCOMPLETE Some(0)"]);
        drop(db);
    }

    /// SQLite says that WAL was not possible only with the mode that it returns. A database in memory cannot have WAL.
    #[test]
    fn a_database_that_does_not_switch_to_wal_is_refused() {
        let e = tune(&Connection::open_in_memory().unwrap()).unwrap_err();
        assert!(e.prerequisite && !e.damaged && e.message.contains("journal mode is still memory"), "{e}");
        let d = PrivateDir::new("wal");
        let db = Db::open(&d.join("db/state.sqlite")).unwrap();
        assert_eq!(db.conn.pragma_query_value(None, "journal_mode", |r| r.get::<_, String>(0)).unwrap(), "wal");
    }

    /// Regression (unbounded kernel read): the boot id was read with `read_to_string` and no
    /// cap, so an oversized file was read whole. It is now refused (empty id, as for any
    /// unreadable boot id) and never allocated in proportion to the file.
    #[test]
    fn boot_id_read_is_bounded() {
        let base = PrivateDir::new("bootid");
        std::fs::write(base.join("ok"), "0f3a6c1e-2b7d-4e2a-9a51-3c0d1f2e4b5a\n").unwrap();
        std::fs::write(base.join("huge"), vec![b'a'; 4 * 1024 * 1024]).unwrap();
        assert_eq!(boot_id_from(&base.join("ok")), "0f3a6c1e-2b7d-4e2a-9a51-3c0d1f2e4b5a");
        assert_eq!(boot_id_from(&base.join("huge")), "", "oversized boot id refused, not read");
        assert_eq!(boot_id_from(&base.join("missing")), "");
        assert_eq!(boot_id().len(), 36, "unchanged on the real /proc");
    }
}
