// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Read-only plan of a state-database migration: steps, preconditions, space and what blocks it
// Implements: ADR-059
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — plan of a migration
// =============================================================================
//! `imvscan db migrate --plan`: what [`super::migrate::migrate_file`] would do now, and what stands in its way.
//!
//! Nothing is written, created or locked: the database is read through the write-free open, and who holds the lock is
//! read from the kernel's lock table. The migration checks everything again itself, so a plan is information and
//! never a permission.

use std::path::Path;

use serde::Serialize;

use super::migrate::{backup_path, foreign_or_damaged, lock_path, newer_schema_error, space};
use super::{DB_SCHEMA_VERSION, Db, DbFile, JobLiveness, StateError, inspect, job_liveness, unwritable};

/// Version of the JSON of the plan.
pub const PLAN_SCHEMA_VERSION: &str = "1";

/// What each step does to the data, in the order of [`super::MIGRATIONS`] from version 1 to 2 on, and the tables it writes anew.
const STEPS: [(&str, &[&str]); DB_SCHEMA_VERSION as usize - 1] = [
    ("scans can be recorded as failed, with the reason; creation time and change counter of the database", &["scans"]),
    ("start time of the process of a scan", &[]),
    ("reasons for incomplete files, containers that were not unpacked, and the policy of a scan", &[]),
    ("number of suspicious files of a scan", &[]),
    ("number of test files of a scan", &[]),
    ("history of the updates of rule providers", &[]),
    ("number of files with other findings of a scan", &[]),
    ("findings of scans that ended without a report", &[]),
];

/// The tables whose rows the migration compares before and after.
const TABLES: [&str; 4] = ["scans", "cache", "counters", "audit"];

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub from: i64,
    pub to: i64,
    /// Never: the way back is the backup.
    pub reversible: bool,
    pub rebuilds: Vec<&'static str>,
    pub description: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Preconditions {
    /// This user can write the database and the files beside it.
    pub database_writable: bool,
    /// This user can create the backup beside the database.
    pub backup_dir_writable: bool,
    /// `None`: the kernel's lock table cannot be read.
    pub exclusive_lock_obtainable: Option<bool>,
    /// Scans recorded as running whose process is proven alive.
    pub active_jobs: Vec<String>,
    /// Scans recorded as running whose process is proven gone.
    pub interrupted_scans: u64,
    pub free_bytes: u64,
    pub required_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub schema_version: &'static str,
    pub database: String,
    /// `None`: there is no database, or an empty one.
    pub current_schema: Option<i64>,
    pub target_schema: i64,
    /// Whether there is something to migrate.
    pub needed: bool,
    pub steps: Vec<Step>,
    pub rows: std::collections::BTreeMap<&'static str, i64>,
    /// `None` if nothing is needed or the database is newer than this program.
    pub preconditions: Option<Preconditions>,
    /// Where the backup would be written now; the name has the time in it.
    pub backup_path: Option<String>,
    /// Nothing stands in the way, or nothing is to be done.
    pub ready: bool,
    pub blocked_by: Vec<String>,
}

/// The plan for the database at `path`. An error is a file that is no state database or cannot be read.
pub fn plan(path: &Path) -> Result<Plan, StateError> {
    let mut p = Plan {
        schema_version: PLAN_SCHEMA_VERSION,
        database: path.display().to_string(),
        current_schema: None,
        target_schema: DB_SCHEMA_VERSION,
        needed: false,
        steps: Vec::new(),
        rows: Default::default(),
        preconditions: None,
        backup_path: None,
        ready: true,
        blocked_by: Vec::new(),
    };
    match inspect(path)? {
        DbFile::Absent => return Ok(p),
        DbFile::Damaged(reason) => return Err(StateError::damaged(path, &reason)),
        DbFile::Present => {}
    }
    let (conn, _) = super::open_snapshot(path)?;
    let v: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    foreign_or_damaged(path, &conn, v)?;
    if v == 0 {
        return Ok(p);
    }
    p.current_schema = Some(v);
    if v > DB_SCHEMA_VERSION {
        p.blocked_by.push(newer_schema_error(path, v).message);
        p.ready = false;
        return Ok(p);
    }
    if v == DB_SCHEMA_VERSION {
        return Ok(p);
    }
    p.needed = true;
    p.steps = (v..DB_SCHEMA_VERSION)
        .map(|from| {
            let (description, rebuilds) = STEPS[from as usize - 1];
            Step { from, to: from + 1, reversible: false, rebuilds: rebuilds.to_vec(), description }
        })
        .collect();
    for t in TABLES {
        p.rows.insert(t, conn.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))?);
    }
    let db = Db { conn, snapshot: None, lock: None, migration: None };
    let (mut active_jobs, mut interrupted_scans) = (Vec::new(), 0);
    for r in db.running_scans()? {
        match job_liveness(&r) {
            JobLiveness::Running => active_jobs.push(r.id),
            JobLiveness::Stale(_) => interrupted_scans += 1,
            JobLiveness::Unknown(_) => {}
        }
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let (free_bytes, required_bytes) = space(path)?;
    let dir_writable = {
        use rustix::fs::{Access, AtFlags, CWD, accessat};
        accessat(CWD, dir, Access::WRITE_OK | Access::EXEC_OK, AtFlags::EACCESS).is_ok()
    };
    let cannot_write = unwritable(path);
    let lock_free = crate::platform::lock_held(&lock_path(path)).ok().map(|held| !held);
    let mut why = Vec::new();
    if let Some(e) = &cannot_write {
        why.push(e.message.clone());
    }
    if let Err(e) = super::refuse_network(dir) {
        why.push(e.message);
    }
    if !dir_writable {
        why.push(format!("{}: this user cannot write the backup here", dir.display()));
    }
    if !active_jobs.is_empty() {
        why.push(format!("running scans: {}", active_jobs.join(", ")));
    } else if lock_free == Some(false) {
        why.push("the database is in use by another iMVScan command".into());
    }
    if free_bytes < required_bytes {
        why.push(format!("not enough free space in {}: {free_bytes} bytes available, {required_bytes} needed", dir.display()));
    }
    p.backup_path = Some(backup_path(path, v).display().to_string());
    p.preconditions = Some(Preconditions {
        database_writable: cannot_write.is_none(),
        backup_dir_writable: dir_writable,
        exclusive_lock_obtainable: lock_free,
        active_jobs,
        interrupted_scans,
        free_bytes,
        required_bytes,
    });
    p.ready = why.is_empty();
    p.blocked_by = why;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_steps_name_the_tables_that_the_migrations_write_anew() {
        assert_eq!(STEPS.len() + 1, super::super::MIGRATIONS.len());
        for ((text, rebuilds), sql) in STEPS.iter().zip(&super::super::MIGRATIONS[1..]) {
            let anew: Vec<&str> = TABLES.into_iter().filter(|t| sql.contains(&format!("DROP TABLE {t};"))).collect();
            assert_eq!(*rebuilds, anew, "{text}");
        }
    }
}
