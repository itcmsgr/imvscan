// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Safe state-database schema migration: lock, free-space check, consistent backup, single-transaction migration, validation and backup retention
// Implements: ADR-059, ADR-044
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — migration routine, backup and lock implementation
// =============================================================================
//! Schema migration of the state database (ADR-059, revised: automatic on upgrade).
//!
//! One routine, [`migrate_file`], serves both paths: a writing command that opens a database
//! with an older schema ([`super::Db::open`]) and `imvscan db migrate` (package scripts call
//! `db migrate --if-needed`). Read-only commands never migrate. A schema is never downgraded:
//! a newer schema is refused without any change.
//!
//! A database that is absent or already current is a no-op: it is only read (schema version,
//! through a write-free read-only open); no lock, backup or status file is written.
//!
//! Order, for a database at schema `0 < v < DB_SCHEMA_VERSION`:
//! 1. **Lock.** Exclusive `flock` on `<db>.lock`. Every writing [`super::Db`] handle holds it
//!    shared for its lifetime (a scan holds it for the whole job), so no migration starts under
//!    an active writer. Jobs recorded `running` whose process is proven alive (written by a
//!    binary that predates the lock) also block. Both are waited for up to
//!    [`MigrateOptions::lock_wait`]; then the migration is refused and nothing is changed.
//! 2. **Free space** in the database directory: at least twice the database and its log plus
//!    1 MiB (backup and migration), else refused before anything is written.
//! 3. **Backup**: `VACUUM INTO` (an SQLite-level consistent copy that includes committed
//!    write-ahead-log data; never a file copy) to `<db>.v<from>-<YYYYMMDDTHHMMSS>Z.bak`,
//!    mode 0600, next to the database, fsynced, then opened and checked (`quick_check`,
//!    schema version) before anything is migrated.
//! 4. **Migration** of every step in one `IMMEDIATE` transaction with its audit record
//!    (`db_migrate`, naming the backup). Every check runs **inside the transaction, before
//!    COMMIT**, so a failed check is a real rollback: after each step its own invariants
//!    ([`check_step`]); at the end the schema version, `foreign_key_check`, `quick_check`, and
//!    the data invariants of every table ([`Invariants`]): every scan record keeps its id,
//!    status, timestamps and totals; cache, counters and earlier audit records are unchanged;
//!    exactly one audit record is added. Any failure rolls back: the database stays at its old
//!    schema, the backup is kept and the error names it. A crash before the commit leaves the
//!    original intact (SQLite journal); the next run migrates again from it.
//! 5. **Status file** `<db>.migration.json` (written atomically): `MIGRATED` with the backup
//!    path, or `MIGRATION_FAILED` with the reason and the backup path, so read-only commands
//!    (`report health`, `status`, metrics) show a failed migration without opening the
//!    database for writing. A later successful migration replaces it.
//! 6. **Retention**: the newest [`MIGRATION_BACKUPS_KEPT`] backups of this database are kept;
//!    each is about the size of the database, and the free-space check covers the new one.
//!
//! Rollback after an upgrade is a restore of the backup recorded in the status file (its name
//! carries the older schema version) **and then** a package downgrade: the older package refuses
//! a newer database. The database alone does not bring back the older binary, and an older binary
//! refuses a newer schema without knowing where the backup is: the status file and the stable name
//! scheme are how an operator finds it.

use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{DB_SCHEMA_VERSION, Db, DbFile, JobLiveness, MIGRATIONS, StateError, inspect, job_liveness, now, uid};
use crate::platform::failure::{fault_error, fault_point};

/// Migration backups kept per database (older ones are removed after a successful migration).
pub const MIGRATION_BACKUPS_KEPT: usize = 5;

/// Default wait for the migration lock and for active scan jobs.
pub const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct MigrateOptions {
    /// How long to wait for writers (scan jobs) to finish before refusing.
    pub lock_wait: Duration,
}

impl Default for MigrateOptions {
    fn default() -> Self {
        MigrateOptions { lock_wait: DEFAULT_LOCK_WAIT }
    }
}

/// A completed migration.
#[derive(Debug, Clone, Serialize)]
pub struct Migration {
    pub from: i64,
    pub to: i64,
    /// Consistent copy of the database at schema `from`, taken before the migration.
    pub backup: String,
    /// Older migration backups removed by retention.
    pub retired_backups: Vec<String>,
}

/// `<db>.lock`: shared by writing handles, exclusive during a migration.
pub(crate) fn lock_path(db: &Path) -> PathBuf {
    let mut s = db.as_os_str().to_owned();
    s.push(".lock");
    s.into()
}

/// Every writing path starts here, so nothing is created beside a database that cannot be written.
pub(crate) fn open_lock(db: &Path) -> Result<std::fs::File, StateError> {
    if let Some(e) = super::unwritable(db) {
        return Err(e);
    }
    super::refuse_network(db.parent().unwrap_or(Path::new(".")))?;
    let lp = lock_path(db);
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(crate::platform::NOFOLLOW_FLAG)
        .open(&lp)
        .map_err(|e| StateError::io(format!("{}: {e}", lp.display())))
}

/// Try to take `f` shared or exclusive until `wait` has passed. `Ok(false)`: still held by another.
pub(crate) fn lock_within(f: &std::fs::File, exclusive: bool, wait: Duration) -> Result<bool, StateError> {
    use rustix::fs::{FlockOperation, flock};
    let op = if exclusive { FlockOperation::NonBlockingLockExclusive } else { FlockOperation::NonBlockingLockShared };
    let deadline = Instant::now() + wait;
    loop {
        match flock(f, op) {
            Ok(()) => return Ok(true),
            Err(rustix::io::Errno::WOULDBLOCK) | Err(rustix::io::Errno::INTR) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(rustix::io::Errno::WOULDBLOCK) => return Ok(false),
            Err(e) => return Err(StateError::io(format!("state database lock: {e}"))),
        }
    }
}

pub(crate) fn unlock(f: &std::fs::File) {
    let _ = rustix::fs::flock(f, rustix::fs::FlockOperation::Unlock);
}

/// Schema version of the database at `path`, read without writing (`PRAGMA user_version`;
/// a database without any schema object reports 0).
pub fn schema_version(path: &Path) -> Result<i64, StateError> {
    Ok(peek(path)?.0)
}

/// (schema version, number of schema objects), read without writing anything.
fn peek(path: &Path) -> Result<(i64, i64), StateError> {
    let (conn, _) = super::open_snapshot(path)?;
    let v: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let objects: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))?;
    Ok((v, objects))
}

/// The migration status file next to `db` (`<db>.migration.json`).
pub fn status_path(db: &Path) -> PathBuf {
    let mut s = db.as_os_str().to_owned();
    s.push(".migration.json");
    s.into()
}

/// The last migration attempt that did not end in a refusal, as recorded in the status file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusRecord {
    /// `MIGRATED` or `MIGRATION_FAILED`.
    pub state: String,
    pub from: i64,
    pub to: i64,
    pub at: String,
    /// Version of the binary that attempted the migration.
    pub engine_version: String,
    /// Backup taken before the attempt (absent when it failed before the backup).
    pub backup: Option<String>,
    /// Why it failed (`MIGRATION_FAILED` only).
    pub reason: Option<String>,
}

pub fn read_status(db: &Path) -> Option<StatusRecord> {
    serde_json::from_slice(&crate::platform::read_regular(&status_path(db), true, 1 << 20).ok()?).ok()
}

fn write_status(db: &Path, rec: &StatusRecord) -> Result<(), String> {
    let text = serde_json::to_string_pretty(rec).map_err(|e| e.to_string())? + "\n";
    crate::platform::write_atomic(&status_path(db), text.as_bytes()).map_err(|e| format!("{}: {e}", status_path(db).display()))
}

/// Migration state of the database at `db`, from its schema version and the status file,
/// read without writing anything (read-only commands).
#[derive(Debug, Clone, Serialize)]
pub struct MigrationState {
    /// `CURRENT`, `MIGRATION_PENDING` (older schema), `MIGRATION_FAILED` (older schema and the
    /// last attempt from it failed), `UNSUPPORTED_NEWER`, `NO_DATABASE` or `UNREADABLE`.
    pub state: &'static str,
    pub schema_version: Option<i64>,
    pub supported_schema_version: i64,
    pub status_file: String,
    /// The status file's record, if any (the last migration or failed attempt).
    pub last: Option<StatusRecord>,
    /// Why the schema version could not be read (`UNREADABLE` only).
    pub error: Option<String>,
}

pub fn migration_state(db: &Path) -> MigrationState {
    let last = read_status(db);
    let mut st = MigrationState {
        state: "CURRENT",
        schema_version: None,
        supported_schema_version: DB_SCHEMA_VERSION,
        status_file: status_path(db).display().to_string(),
        last,
        error: None,
    };
    match inspect(db) {
        Ok(DbFile::Absent) => {
            st.state = "NO_DATABASE";
            return st;
        }
        Ok(DbFile::Damaged(r)) => {
            st.state = "UNREADABLE";
            st.error = Some(r);
            return st;
        }
        Err(e) => {
            st.state = "UNREADABLE";
            st.error = Some(e.message);
            return st;
        }
        Ok(DbFile::Present) => {}
    }
    match peek(db) {
        Ok((v, _)) => {
            st.schema_version = Some(v);
            st.state = if v > DB_SCHEMA_VERSION {
                "UNSUPPORTED_NEWER"
            } else if v > 0 && v < DB_SCHEMA_VERSION {
                match &st.last {
                    Some(r) if r.state == "MIGRATION_FAILED" && r.from == v => "MIGRATION_FAILED",
                    _ => "MIGRATION_PENDING",
                }
            } else {
                "CURRENT"
            };
        }
        Err(e) => {
            st.state = "UNREADABLE";
            st.error = Some(e.message);
        }
    }
    st
}

/// Newest migration backup of `db` taken at schema `version` (the one to restore with a
/// package downgrade to a build of that schema).
pub fn newest_backup(db: &Path, version: i64) -> Option<PathBuf> {
    backups(db).into_iter().filter(|(v, _, _)| *v == version).max_by(|a, b| a.1.cmp(&b.1)).map(|(_, _, p)| p)
}

/// Migration backups of `db`: (schema version, timestamp, path).
fn backups(db: &Path) -> Vec<(i64, String, PathBuf)> {
    let (Some(dir), Some(name)) = (db.parent(), db.file_name().and_then(|n| n.to_str())) else { return Vec::new() };
    let prefix = format!("{name}.v");
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    rd.filter_map(|e| e.ok())
        .filter_map(|e| {
            let n = e.file_name().into_string().ok()?;
            let rest = n.strip_prefix(&prefix)?.strip_suffix(".bak")?;
            let (v, ts) = rest.split_once('-')?;
            Some((v.parse().ok()?, ts.to_string(), dir.join(&n)))
        })
        .collect()
}

/// The error of a database whose schema is newer than this build, naming the backup that
/// matches this build (made when that database was migrated past it), if one exists.
pub(crate) fn newer_schema_error(path: &Path, v: i64) -> StateError {
    let restore = match newest_backup(path, DB_SCHEMA_VERSION) {
        Some(b) => format!(
            " To return to this version: first restore the matching backup {} (schema v{DB_SCHEMA_VERSION}, taken before the \
             migration), then install the package of this version, which refuses a newer database.",
            b.display()
        ),
        None => format!(
            " No migration backup at schema v{DB_SCHEMA_VERSION} was found next to it; see {} for the last migration.",
            status_path(path).display()
        ),
    };
    StateError::prerequisite(format!(
        "{}: schema version {v} is newer than this build supports ({DB_SCHEMA_VERSION}); refusing to use it (no downgrade).{restore}",
        path.display()
    ))
}

fn refuse_foreign(path: &Path, v: i64, objects: i64) -> Result<(), StateError> {
    if v == 0 && objects > 0 { Err(StateError::damaged(path, &super::foreign_file(objects))) } else { Ok(()) }
}

/// Refuse a file that has tables and no schema version: it is no state database.
pub(super) fn foreign_or_damaged(path: &Path, conn: &Connection, v: i64) -> Result<(), StateError> {
    refuse_foreign(path, v, conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))?)
}

/// Free bytes beside the database, and the bytes that the backup and the migration need.
pub(super) fn space(path: &Path) -> Result<(u64, u64), StateError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let size = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let need = 2 * (size(path) + size(&super::wal_file(path))) + (1 << 20);
    let avail = rustix::fs::statvfs(dir)
        .map(|s| s.f_bavail.saturating_mul(s.f_frsize))
        .map_err(|e| StateError::io(format!("{}: {e}", dir.display())))?;
    Ok((if fault_error("state_migrate_free_space") { 0 } else { avail }, need))
}

/// A name for the backup of schema `from` that is not in use.
pub(super) fn backup_path(path: &Path, from: i64) -> PathBuf {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // 2026-12-20T14:22:33.123Z -> 20261220T142233
    let ts: String = now().get(..19).unwrap_or_default().chars().filter(|c| *c != '-' && *c != ':').collect();
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut bp = dir.join(format!("{name}.v{from}-{ts}Z.bak"));
    let mut n = 1;
    while bp.exists() {
        bp = dir.join(format!("{name}.v{from}-{ts}Z{n}.bak"));
        n += 1;
    }
    bp
}

/// Migrate the database at `path` to [`DB_SCHEMA_VERSION`] (see the module documentation).
/// `Ok(None)`: nothing to do (absent, already current, or empty and uninitialised). Errors:
/// `prerequisite` = refused, nothing changed (newer schema, active scan, lock held); `damaged`
/// = not a usable state database; otherwise an operational failure (free space, backup,
/// migration or validation), with the database unchanged and any backup named in the message.
pub fn migrate_file(path: &Path, opts: &MigrateOptions) -> Result<Option<Migration>, StateError> {
    match inspect(path)? {
        DbFile::Absent => return Ok(None),
        DbFile::Damaged(reason) => return Err(StateError::damaged(path, &reason)),
        DbFile::Present => {}
    }
    // No-op fast path: read-only, nothing written.
    let (v, objects) = peek(path)?;
    if v > DB_SCHEMA_VERSION {
        return Err(newer_schema_error(path, v));
    }
    refuse_foreign(path, v, objects)?;
    if v == DB_SCHEMA_VERSION || v == 0 {
        return Ok(None);
    }
    let lock = open_lock(path)?;
    let deadline = Instant::now() + opts.lock_wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if !lock_within(&lock, true, left)? {
            return Err(StateError::prerequisite(format!(
                "{}: schema migration v{v} -> v{DB_SCHEMA_VERSION} not started: the database is in use by another iMVScan \
                 command (scan job) after waiting {} s; the database is unchanged; retry when it is idle",
                path.display(),
                opts.lock_wait.as_secs()
            )));
        }
        match live_job(path)? {
            None => break,
            Some(id) if Instant::now() >= deadline => {
                unlock(&lock);
                return Err(StateError::prerequisite(format!(
                    "{}: schema migration v{v} -> v{DB_SCHEMA_VERSION} not started: scan job {id} is running (process alive) \
                     after waiting {} s; the database is unchanged; retry when it has finished",
                    path.display(),
                    opts.lock_wait.as_secs()
                )));
            }
            Some(_) => {
                unlock(&lock);
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    let r = migrate_locked(path);
    // Status file: refusals (prerequisite) are transient and not recorded.
    let rec = match &r {
        Ok(Some(m)) => Some(StatusRecord {
            state: "MIGRATED".into(),
            from: m.from,
            to: m.to,
            at: now(),
            engine_version: env!("CARGO_PKG_VERSION").into(),
            backup: Some(m.backup.clone()),
            reason: None,
        }),
        Err(e) if !e.prerequisite => Some(StatusRecord {
            state: "MIGRATION_FAILED".into(),
            from: v,
            to: DB_SCHEMA_VERSION,
            at: now(),
            engine_version: env!("CARGO_PKG_VERSION").into(),
            backup: newest_backup(path, v).map(|b| b.display().to_string()).filter(|b| e.message.contains(b.as_str())),
            reason: Some(e.message.clone()),
        }),
        _ => None,
    };
    unlock(&lock);
    if let Some(rec) = rec
        && let Err(we) = write_status(path, &rec)
    {
        return match r {
            Ok(_) => Ok(r?), // the migration itself succeeded; the record is informational
            Err(e) => Err(StateError::io(format!("{}; the failure could not be recorded: {we}", e.message))),
        };
    }
    r
}

fn open_rw(path: &Path) -> Result<Connection, StateError> {
    // Never SQLITE_OPEN_CREATE: a file removed meanwhile is an error, not a new database.
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    c.busy_timeout(super::BUSY_TIMEOUT)?;
    Ok(c)
}

/// Schema version, refusing a newer or a foreign (version 0 with content) database.
fn version_of(path: &Path, c: &Connection) -> Result<i64, StateError> {
    let v: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if v > DB_SCHEMA_VERSION {
        return Err(newer_schema_error(path, v));
    }
    if v == 0 {
        let objects: i64 = c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))?;
        if objects > 0 {
            return Err(StateError::damaged(path, &super::foreign_file(objects)));
        }
    }
    Ok(v)
}

/// A job recorded `running` whose process is proven alive.
fn live_job(path: &Path) -> Result<Option<String>, StateError> {
    let db = Db { conn: open_rw(path)?, snapshot: None, lock: None, migration: None };
    Ok(db.running_scans()?.into_iter().find(|r| job_liveness(r) == JobLiveness::Running).map(|r| r.id))
}

fn quick_ok(c: &Connection) -> Result<bool, StateError> {
    let mut st = c.prepare("PRAGMA quick_check")?;
    let v: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(v == ["ok"])
}

/// Data invariants of a migration, taken before it and compared inside the migration
/// transaction before COMMIT. Digests cover the columns every schema version has (v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invariants {
    /// Every scan record: id, status, timestamps, process identity, roots, result, exit code,
    /// totals and report path.
    scans: (i64, [u8; 32]),
    /// Every cache record: path, identity, fingerprints, digests and findings.
    cache: (i64, [u8; 32]),
    /// Every counter (name, value).
    counters: (i64, [u8; 32]),
    /// The audit records that existed before (id, time, uid, action, detail).
    audit: (i64, [u8; 32]),
    max_audit_id: i64,
}

fn digest(c: &Connection, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<(i64, [u8; 32]), StateError> {
    let mut st = c.prepare(sql)?;
    let n = st.column_count();
    let mut rows = st.query(args)?;
    let (mut count, mut h) = (0i64, Sha256::new());
    while let Some(r) = rows.next()? {
        count += 1;
        for i in 0..n {
            h.update(format!("{:?}\u{1f}", r.get_ref(i)?).as_bytes());
        }
        h.update(b"\x1e");
    }
    Ok((count, h.finalize().into()))
}

pub(crate) fn invariants(c: &Connection) -> Result<Invariants, StateError> {
    let max_audit_id: i64 = c.query_row("SELECT COALESCE(MAX(id), 0) FROM audit", [], |r| r.get(0))?;
    Ok(Invariants {
        scans: digest(
            c,
            "SELECT id, started_at, started_unix, completed_at, completed_unix, status, pid, boot_id, generation, mode, roots, \
             result, exit_code, files_discovered, files_scanned, files_cache_hit, files_hash_reevaluated, files_incomplete, \
             files_detected, findings, corpus_bytes, bytes_read, load_ms, scan_ms, wall_ms, cpu_ms, peak_rss_bytes, report_path \
             FROM scans ORDER BY id",
            &[],
        )?,
        cache: digest(
            c,
            "SELECT path, dev_major, dev_minor, ino, size, mtime_s, mtime_ns, ctime_s, ctime_ns, hash_fp, body_fp, yara_fp, \
             md5, sha1, sha256, findings, scan_id, seen_scan FROM cache ORDER BY path",
            &[],
        )?,
        counters: digest(c, "SELECT name, value FROM counters ORDER BY name", &[])?,
        audit: digest(c, "SELECT id, ts, uid, action, detail FROM audit WHERE id <= ?1 ORDER BY id", &[&max_audit_id])?,
        max_audit_id,
    })
}

fn count(c: &Connection, sql: &str) -> Result<i64, StateError> {
    Ok(c.query_row(sql, [], |r| r.get(0))?)
}

/// Invariants of the migration step that produced schema `version`, checked right after the
/// step inside the migration transaction. Each step adds structure only: new columns of
/// existing records are NULL (nothing is derived for old records), scan ids stay unique.
pub(crate) fn check_step(c: &Connection, version: i64) -> Result<(), String> {
    let e = |x: StateError| x.message;
    let fail = |what: &str| Err(format!("migration step to v{version}: {what}"));
    if count(c, "SELECT COUNT(*) - COUNT(DISTINCT id) FROM scans").map_err(e)? != 0 {
        return fail("scan ids are not unique");
    }
    match version {
        1 => {}
        2 => {
            // Table rebuilt with the `failed` status; meta and the sequence triggers added.
            if count(c, "SELECT COUNT(*) FROM scans WHERE failure_reason IS NOT NULL").map_err(e)? != 0 {
                return fail("failure_reason must be NULL for records written before v2");
            }
            if count(c, "SELECT COUNT(*) FROM meta WHERE key IN ('created_unix', 'state_seq', 'instance')").map_err(e)? != 3 {
                return fail("meta must hold created_unix, state_seq and instance");
            }
            if count(c, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'seq\\_%' ESCAPE '\\'").map_err(e)? != 6 {
                return fail("the six state-sequence triggers must exist");
            }
            let sql: String = c
                .query_row("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scans'", [], |r| r.get(0))
                .map_err(|x| x.to_string())?;
            if !sql.contains("'failed'") {
                return fail("the scans status constraint must accept 'failed'");
            }
        }
        3 => {
            if count(c, "SELECT COUNT(*) FROM scans WHERE proc_start IS NOT NULL").map_err(e)? != 0 {
                return fail("proc_start must be NULL for records written before v3");
            }
        }
        4 => {
            if count(
                c,
                "SELECT COUNT(*) FROM scans WHERE policy IS NOT NULL OR incomplete_by_reason IS NOT NULL \
                 OR not_unpacked_by_format IS NOT NULL",
            )
            .map_err(e)?
                != 0
            {
                return fail("policy, incomplete_by_reason and not_unpacked_by_format must be NULL for records written before v4");
            }
        }
        5 => {
            if count(c, "SELECT COUNT(*) FROM scans WHERE files_suspicious IS NOT NULL").map_err(e)? != 0 {
                return fail("files_suspicious must be NULL for records written before v5");
            }
        }
        6 => {
            if count(c, "SELECT COUNT(*) FROM scans WHERE files_test IS NOT NULL").map_err(e)? != 0 {
                return fail("files_test must be NULL for records written before v6");
            }
        }
        7 => {
            if count(c, "SELECT COUNT(*) FROM feed_updates").map_err(e)? != 0 {
                return fail("feed_updates must be empty: earlier updates were not recorded");
            }
            if count(c, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'seq\\_feed\\_updates\\_%' ESCAPE '\\'")
                .map_err(e)?
                != 2
            {
                return fail("the two state-sequence triggers of feed_updates must exist");
            }
        }
        8 => {
            if count(c, "SELECT COUNT(*) FROM scans WHERE files_other_findings IS NOT NULL").map_err(e)? != 0 {
                return fail("files_other_findings must be NULL for records written before v8");
            }
        }
        9 => {
            if count(c, "SELECT COUNT(*) FROM detections").map_err(e)? != 0 {
                return fail("detections must be empty: nothing was saved for records written before v9");
            }
        }
        _ => return fail("no invariants defined for this step"),
    }
    Ok(())
}

/// The whole-migration checks inside the transaction, before COMMIT.
fn check_final(c: &Connection, before: &Invariants) -> Result<(), String> {
    let e = |x: StateError| x.message;
    let v: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(|x| x.to_string())?;
    if v != DB_SCHEMA_VERSION {
        return Err(format!("schema version {v} after migration, expected {DB_SCHEMA_VERSION}"));
    }
    let after = invariants(c).map_err(e)?;
    for (name, b, a) in [
        ("scan records", before.scans, after.scans),
        ("cache records", before.cache, after.cache),
        ("counters", before.counters, after.counters),
    ] {
        if a != b {
            return Err(format!("{name} changed ({} rows before, {} after, or their content)", b.0, a.0));
        }
    }
    let old_audit =
        digest(c, "SELECT id, ts, uid, action, detail FROM audit WHERE id <= ?1 ORDER BY id", &[&before.max_audit_id]).map_err(e)?;
    if old_audit != before.audit {
        return Err("earlier audit records changed".into());
    }
    if count(c, &format!("SELECT COUNT(*) FROM audit WHERE id > {} AND action = 'db_migrate'", before.max_audit_id)).map_err(e)? != 1
        || count(c, &format!("SELECT COUNT(*) FROM audit WHERE id > {}", before.max_audit_id)).map_err(e)? != 1
    {
        return Err("exactly one audit record (db_migrate) must be added".into());
    }
    let mut st = c.prepare("PRAGMA foreign_key_check").map_err(|x| x.to_string())?;
    if st.query([]).map_err(|x| x.to_string())?.next().map_err(|x| x.to_string())?.is_some() {
        return Err("foreign_key_check reports violations".into());
    }
    if !quick_ok(c).map_err(e)? {
        return Err("quick_check reports problems".into());
    }
    Ok(())
}

/// Steps 2–4 and retention, under the exclusive lock.
fn migrate_locked(path: &Path) -> Result<Option<Migration>, StateError> {
    let mut conn = open_rw(path)?;
    let from = version_of(path, &conn)?;
    if from >= DB_SCHEMA_VERSION || from == 0 {
        return Ok(None); // migrated by another process meanwhile
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    // 2. Free space for the backup and the migration.
    let (avail, need) = space(path)?;
    if avail < need {
        return Err(StateError::io(format!(
            "{}: schema migration v{from} -> v{DB_SCHEMA_VERSION} not started: not enough free space in {} ({avail} bytes \
             available, {need} needed for the backup and the migration); the database is unchanged",
            path.display(),
            dir.display()
        )));
    }
    // 3. Consistent, verified backup.
    let backup = backup(path, &conn, from)?;
    let b = backup.display().to_string();
    let failed = |e: String| {
        StateError::io(format!(
            "{}: schema migration v{from} -> v{DB_SCHEMA_VERSION} failed and was rolled back: {e}. The database is unchanged \
             (schema v{from}); the backup taken before the attempt is kept at {b}",
            path.display()
        ))
    };
    // 4. One transaction: every step with its invariants, the audit record and the final
    // checks, all before COMMIT.
    let run = (|| -> Result<(), String> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|x| x.to_string())?;
        let cur: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(|x| x.to_string())?;
        if cur != from {
            return Err(format!("schema version changed to {cur} while preparing the migration"));
        }
        let before = invariants(&tx).map_err(|x| x.message)?;
        for (i, m) in MIGRATIONS.iter().enumerate().skip(from as usize) {
            tx.execute_batch(m).map_err(|x| x.to_string())?;
            tx.pragma_update(None, "user_version", (i + 1) as i64).map_err(|x| x.to_string())?;
            check_step(&tx, (i + 1) as i64)?;
            // Test hooks: a failure (or a crash) between migration steps.
            fault_point("state_migrate_step");
            if fault_error("state_migrate_step") {
                return Err("injected failure at state_migrate_step".into());
            }
        }
        if fault_error("state_migrate_tamper") {
            // Test hook: a migration that changed data must be caught by the final checks.
            tx.execute("UPDATE scans SET result = 'TAMPERED' WHERE rowid = (SELECT MIN(rowid) FROM scans)", [])
                .map_err(|x| x.to_string())?;
        }
        tx.execute(
            "INSERT INTO audit(ts, uid, action, detail) VALUES (?1, ?2, 'db_migrate', ?3)",
            params![now(), uid(), serde_json::json!({ "from": from, "to": DB_SCHEMA_VERSION, "backup": b }).to_string()],
        )
        .map_err(|x| x.to_string())?;
        check_final(&tx, &before)?;
        tx.commit().map_err(|x| x.to_string())?;
        Ok(())
    })();
    run.map_err(failed)?;
    // Retention.
    Ok(Some(Migration { from, to: DB_SCHEMA_VERSION, backup: b, retired_backups: retire_backups(path) }))
}

/// `VACUUM INTO` a new 0600 file next to the database, fsynced and checked.
fn backup(path: &Path, conn: &Connection, from: i64) -> Result<PathBuf, StateError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let bp = backup_path(path, from);
    let io = |e: String| {
        StateError::io(format!(
            "{}: schema migration v{from} -> v{DB_SCHEMA_VERSION} not started: backup {} failed: {e}; the database is unchanged",
            path.display(),
            bp.display()
        ))
    };
    let Some(target) = bp.to_str().map(str::to_string) else { return Err(io("backup path is not valid UTF-8".into())) };
    let r = (|| -> Result<(), String> {
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(crate::platform::NOFOLLOW_FLAG)
                .open(&bp)
                .map_err(|e| e.to_string())?,
        );
        conn.execute("VACUUM INTO ?1", params![target]).map_err(|e| e.to_string())?;
        crate::platform::open_regular(&bp, true).map_err(|e| e.to_string())?.sync_all().map_err(|e| e.to_string())?;
        crate::platform::sync_dir(dir).map_err(|e| e.to_string())?;
        let c = Connection::open_with_flags(&bp, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|e| e.to_string())?;
        let v: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(|e| e.to_string())?;
        if v != from || !quick_ok(&c).map_err(|e| e.to_string())? {
            return Err(format!("the backup does not verify (schema v{v})"));
        }
        Ok(())
    })();
    match r {
        Ok(()) => Ok(bp),
        Err(e) => {
            let _ = std::fs::remove_file(&bp);
            Err(io(e))
        }
    }
}

/// Keep the newest [`MIGRATION_BACKUPS_KEPT`] backups of `db`; returns the removed paths.
fn retire_backups(db: &Path) -> Vec<String> {
    let mut all = backups(db);
    all.sort_by(|a, b| b.1.cmp(&a.1));
    all.into_iter()
        .skip(MIGRATION_BACKUPS_KEPT)
        .filter_map(|(_, _, p)| std::fs::remove_file(&p).ok().map(|_| p.display().to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_at(version: usize) -> Connection {
        let c = Connection::open_in_memory().unwrap();
        for m in &MIGRATIONS[..version] {
            c.execute_batch(m).unwrap();
        }
        c.pragma_update(None, "user_version", version as i64).unwrap();
        c.execute(
            "INSERT INTO scans(id, started_at, started_unix, status, pid, boot_id, mode, roots) \
             VALUES ('S1', '2026-12-01T00:00:00Z', 1, 'complete', 1, 'b', 'portable', '[]')",
            [],
        )
        .unwrap();
        c
    }

    #[test]
    fn every_step_has_invariants_that_hold_after_it_and_catch_a_violation() {
        for v in 1..=DB_SCHEMA_VERSION as usize {
            assert_eq!(check_step(&db_at(v), v as i64), Ok(()), "v{v}");
        }
        let bad: &[(usize, &str)] = &[
            (2, "UPDATE scans SET failure_reason = 'x'"),
            (2, "DELETE FROM meta WHERE key = 'instance'"),
            (2, "DROP TRIGGER seq_audit_ins"),
            (3, "UPDATE scans SET proc_start = 1"),
            (4, "UPDATE scans SET policy = 'x'"),
            (4, "UPDATE scans SET incomplete_by_reason = '{}'"),
            (4, "UPDATE scans SET not_unpacked_by_format = '{}'"),
            (5, "UPDATE scans SET files_suspicious = 0"),
            (6, "UPDATE scans SET files_test = 0"),
            (7, "DROP TRIGGER seq_feed_updates_upd"),
            (
                7,
                "INSERT INTO feed_updates(provider, started_at, started_unix, mode, accept_fewer, pid, boot_id) \
                 VALUES ('p', '2026-12-01T00:00:00Z', 1, 'm', 0, 1, 'b')",
            ),
            (8, "UPDATE scans SET files_other_findings = 0"),
            (9, "INSERT INTO detections(scan_id, path, status, result, result_sha256) VALUES ('x', x'2f', 'DETECTED', '{}', x'00')"),
        ];
        for (v, sql) in bad {
            let c = db_at(*v);
            c.execute_batch(sql).unwrap();
            assert!(check_step(&c, *v as i64).is_err(), "v{v}: {sql}");
        }
        assert!(check_step(&db_at(5), DB_SCHEMA_VERSION + 1).is_err(), "a step without invariants is refused");
    }

    /// From the format of 0.2.0 to that of 0.3.0, one step after the other, with a scan that is already recorded.
    #[test]
    fn each_step_from_v4_keeps_the_records() {
        let c = db_at(4);
        let before = invariants(&c).unwrap();
        for v in 5..=DB_SCHEMA_VERSION {
            c.execute_batch(MIGRATIONS[v as usize - 1]).unwrap();
            assert_eq!(check_step(&c, v), Ok(()), "v{v}");
            assert_eq!(invariants(&c).unwrap(), before, "v{v}");
        }
    }

    #[test]
    fn data_invariants_detect_changed_rows() {
        let c = db_at(DB_SCHEMA_VERSION as usize);
        c.execute("INSERT INTO counters(name, value) VALUES ('scans_total', 1)", []).unwrap();
        let before = invariants(&c).unwrap();
        assert_eq!(invariants(&c).unwrap(), before);
        for sql in [
            "UPDATE scans SET status = 'interrupted'",
            "UPDATE scans SET started_unix = 2",
            "UPDATE counters SET value = 2",
            "DELETE FROM scans",
        ] {
            let c2 = db_at(DB_SCHEMA_VERSION as usize);
            c2.execute("INSERT INTO counters(name, value) VALUES ('scans_total', 1)", []).unwrap();
            c2.execute_batch(sql).unwrap();
            assert_ne!(invariants(&c2).unwrap(), before, "{sql}");
        }
    }
}
