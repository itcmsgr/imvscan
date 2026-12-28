// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Automatic state-database migration tests: backup, lock, rollback, status file, read-only commands, retention and recovery
// Implements: ADR-059, ADR-058
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — migration test design and implementation
// =============================================================================
//! Automatic, safe schema migration (ADR-059, revised). A database exactly as a schema-v3
//! build left it is migrated by the first writing command (or `db migrate`), never by a
//! read-only command; refusals change nothing (exit 3); failures roll back, keep the backup and
//! are visible to read-only commands (exit 4). Portable mode, synthetic data only.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use imvscan::state::DB_SCHEMA_VERSION;
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

/// id, status, started_unix, result, exit_code, files_scanned, files_incomplete, proc_start.
type V3Row = (String, String, i64, Option<String>, Option<i64>, Option<i64>, Option<i64>, Option<i64>);

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        let r = Root(r);
        r.w("etc/imvscan/rules.d/local.ndb", b"P3.Mig.Marker:0:*:494d565343414e2d4d49472d4d41524b4552\n");
        r.w("tree/a.txt", b"nothing to see here");
        r.w("tree/b.txt", b"also clean");
        let (c, _, e) = r.raw(&["signatures", "compile"], &[]);
        assert_eq!(c, 0, "compile: {e}");
        r
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
    }
    fn raw(&self, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args);
        for (k, v) in env {
            c.env(k, v);
        }
        let o = c.output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str], env: &[(&str, &str)]) -> (i32, Value, String) {
        let (c, o, e) = self.raw(args, env);
        (c, serde_json::from_str(&o).unwrap_or(Value::Null), e)
    }
    fn scan(&self, env: &[(&str, &str)]) -> (i32, String) {
        let tree = self.p("tree");
        let (c, _, e) = self.raw(&["scan", "--all", tree.to_str().unwrap()], env);
        (c, e)
    }
    fn db_dir(&self) -> PathBuf {
        self.p("var/lib/imvscan/db")
    }
    fn db_path(&self) -> PathBuf {
        self.db_dir().join("state.sqlite")
    }
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.db_path()).unwrap()
    }
    fn version(&self) -> i64 {
        self.db().pragma_query_value(None, "user_version", |r| r.get(0)).unwrap()
    }
    /// Migration backups next to the database (sorted).
    fn backups(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(self.db_dir())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_str().unwrap().ends_with(".bak"))
            .collect();
        v.sort();
        v
    }
    fn listing(&self) -> Vec<(String, u64, i64)> {
        use std::os::unix::fs::MetadataExt;
        let mut v: Vec<(String, u64, i64)> = fs::read_dir(self.db_dir())
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let m = e.metadata().unwrap();
                (e.file_name().into_string().unwrap(), m.len(), m.mtime_nsec() + m.mtime() * 1_000_000_000)
            })
            .collect();
        v.sort();
        v
    }
    /// The same installation as a build with schema `v` (4 or 5) left it.
    fn fixture_of(&self, v: i64) {
        self.v3_fixture();
        let db = self.db();
        for m in &imvscan::state::MIGRATIONS[3..v as usize] {
            db.execute_batch(m).unwrap();
        }
        db.execute("UPDATE scans SET policy = 'p', incomplete_by_reason = '{\"size_limit\":1}'", []).unwrap();
        if v == 5 {
            db.execute("UPDATE scans SET files_suspicious = 2", []).unwrap();
        }
        db.pragma_update(None, "user_version", v).unwrap();
    }
    fn status_file(&self) -> Option<Value> {
        fs::read(self.db_dir().join("state.sqlite.migration.json")).ok().map(|b| serde_json::from_slice(&b).unwrap())
    }
    /// A database exactly as a schema-v3 build left it: one completed scan, a cache record,
    /// counters and audit records.
    fn v3_fixture(&self) {
        fs::create_dir_all(self.db_dir()).unwrap();
        fs::set_permissions(self.db_dir(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = self.db();
        db.execute_batch(imvscan::state::MIGRATIONS[0]).unwrap();
        db.execute(
            "INSERT INTO audit(ts, uid, action, detail) VALUES ('2026-12-01T10:00:00.000Z', 0, 'db_migrate', '{\"from\":0,\"to\":1}')",
            [],
        )
        .unwrap();
        for m in &imvscan::state::MIGRATIONS[1..3] {
            db.execute_batch(m).unwrap();
        }
        db.pragma_update(None, "user_version", 3).unwrap();
        db.execute(
            "INSERT INTO scans(id, started_at, started_unix, completed_at, completed_unix, status, pid, boot_id, proc_start, mode, \
             roots, result, exit_code, files_discovered, files_scanned, files_incomplete, files_detected, findings, bytes_read) \
             VALUES ('SCAN-V3-1', '2026-12-01T10:01:00.000Z', 1796119260, '2026-12-01T10:02:00.000Z', 1796119320, 'complete', 1, \
             'b', 7, 'portable', '[\"/srv\"]', 'INCOMPLETE', 2, 10, 9, 1, 0, 0, 4096)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO cache(path, dev_major, dev_minor, ino, size, mtime_s, mtime_ns, ctime_s, ctime_ns, hash_fp, body_fp, \
             yara_fp, findings, scan_id, seen_scan) VALUES (x'2f7372762f61', 8, 1, 42, 5, 1, 0, 1, 0, 'h', 'b', 'y', '[]', \
             'SCAN-V3-1', 'SCAN-V3-1')",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO counters(name, value) VALUES ('scans_total', 1), ('scans_incomplete_total', 1)", []).unwrap();
        db.execute("INSERT INTO audit(ts, uid, action, detail) VALUES ('2026-12-01T10:03:00.000Z', 0, 'db_check', '{\"ok\":true}')", [])
            .unwrap();
        drop(db);
        fs::set_permissions(self.db_path(), fs::Permissions::from_mode(0o600)).unwrap();
    }
    /// The v3 record and its totals, as read from `path`.
    fn v3_row(path: &std::path::Path) -> V3Row {
        let c = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        c.query_row(
            "SELECT id, status, started_unix, result, exit_code, files_scanned, files_incomplete, proc_start FROM scans \
             WHERE id = 'SCAN-V3-1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
        )
        .unwrap()
    }
}

fn expected_v3_row() -> V3Row {
    ("SCAN-V3-1".into(), "complete".into(), 1_796_119_260, Some("INCOMPLETE".into()), Some(2), Some(9), Some(1), Some(7))
}

fn quick_check(path: &std::path::Path) -> String {
    let c = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.query_row("PRAGMA quick_check", [], |r| r.get(0)).unwrap()
}

fn prom_value(text: &str, name: &str) -> Option<f64> {
    text.lines().find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')).and_then(|v| v.parse().ok()))
}

#[test]
fn scan_migrates_a_v3_database_automatically_after_a_verified_backup() {
    let r = Root::new("auto");
    r.v3_fixture();
    let (c, e) = r.scan(&[]);
    assert_eq!(c, 0, "{e}");
    assert!(e.contains(&format!("state database migrated from schema v3 to v{DB_SCHEMA_VERSION}; backup")), "{e}");
    assert_eq!(r.version(), DB_SCHEMA_VERSION);
    // Every v3 record keeps its id, status, timestamps and totals; new columns are NULL.
    assert_eq!(Root::v3_row(&r.db_path()), expected_v3_row());
    let new_cols: (Option<String>, Option<String>, Option<String>) = r
        .db()
        .query_row("SELECT policy, incomplete_by_reason, not_unpacked_by_format FROM scans WHERE id = 'SCAN-V3-1'", [], |x| {
            Ok((x.get(0)?, x.get(1)?, x.get(2)?))
        })
        .unwrap();
    assert_eq!(new_cols, (None, None, None));
    let cache: i64 = r.db().query_row("SELECT COUNT(*) FROM cache WHERE scan_id = 'SCAN-V3-1'", [], |x| x.get(0)).unwrap();
    assert_eq!(cache, 1);
    // Backup: stable name (source schema version + UTC time), 0600, a consistent v3 database.
    let b = r.backups();
    assert_eq!(b.len(), 1, "{b:?}");
    let name = b[0].file_name().unwrap().to_str().unwrap().to_string();
    let ts = name.strip_prefix("state.sqlite.v3-").and_then(|x| x.strip_suffix("Z.bak")).unwrap_or_else(|| panic!("{name}"));
    assert!(ts.len() == 15 && ts.as_bytes()[8] == b'T' && ts.chars().filter(|c| c.is_ascii_digit()).count() == 14, "{name}");
    assert!(e.contains(b[0].to_str().unwrap()), "the notice names the backup: {e}");
    assert_eq!(fs::metadata(&b[0]).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(quick_check(&b[0]), "ok");
    let bv: i64 = rusqlite::Connection::open(&b[0]).unwrap().pragma_query_value(None, "user_version", |x| x.get(0)).unwrap();
    assert_eq!(bv, 3);
    assert_eq!(Root::v3_row(&b[0]), expected_v3_row());
    // Audit record naming the backup; status file MIGRATED.
    let detail: String =
        r.db().query_row("SELECT detail FROM audit WHERE action = 'db_migrate' ORDER BY id DESC LIMIT 1", [], |x| x.get(0)).unwrap();
    let d: Value = serde_json::from_str(&detail).unwrap();
    assert_eq!((d["from"].as_i64(), d["to"].as_i64(), d["backup"].as_str()), (Some(3), Some(DB_SCHEMA_VERSION), b[0].to_str()));
    let st = r.status_file().expect("status file");
    assert_eq!((st["state"].as_str(), st["from"].as_i64(), st["backup"].as_str()), (Some("MIGRATED"), Some(3), b[0].to_str()));
    // Second run: nothing to do, no new backup.
    let (c, v, e) = r.json(&["db", "migrate"], &[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!((v["migrated"].as_bool(), v["reason"].as_str()), (Some(false), Some("already current")));
    let (c, e) = r.scan(&[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(r.backups(), b);
}

#[test]
fn read_only_commands_never_migrate_and_report_migration_pending() {
    let r = Root::new("ro");
    r.v3_fixture();
    let before = r.listing();
    let (c, v, e) = r.json(&["report", "health", "--json"], &[]);
    assert_eq!(c, 0, "warnings only: {e}");
    assert_eq!(v["migration"]["state"], "MIGRATION_PENDING");
    let chk = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "state_database").unwrap().clone();
    assert_eq!(chk["level"], "warn");
    assert!(chk["detail"].as_str().unwrap().contains("MIGRATION_PENDING: schema v3"), "{chk}");
    let (c, v, e) = r.json(&["status", "--json"], &[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(v["migration"]["state"], "MIGRATION_PENDING");
    assert_eq!(v["not_known"][0]["what"], "scan_history", "{v}");
    let t = r.raw(&["status"], &[]).1;
    assert!(t.contains("Not checked: the scan history cannot be read") && !t.contains("No previous scan"), "{t}");
    let (c, o, e) = r.raw(&["metrics", "show"], &[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(prom_value(&o, "imvscan_state_migration_pending"), Some(1.0), "{o}");
    assert_eq!(prom_value(&o, "imvscan_state_migration_failed"), Some(0.0), "{o}");
    let (c, _, e) = r.raw(&["db", "info"], &[]);
    assert_eq!(c, 3, "{e}");
    assert!(e.contains("migration pending") && e.contains("read-only commands do not migrate"), "{e}");
    let (c, _, e) = r.raw(&["metrics", "publish"], &[]);
    assert_eq!(c, 0, "{e}");
    // Nothing in the database directory was created or changed (no lock, backup or status file).
    assert_eq!(r.listing(), before);
    assert_eq!(r.version(), 3);
}

#[test]
fn migration_waits_for_an_active_scan_then_refuses_without_any_change() {
    use std::os::unix::fs::OpenOptionsExt;
    let r = Root::new("lock");
    r.v3_fixture();
    let before = r.listing();
    // A writer (scan job) holds the lock shared.
    let lock =
        fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(r.db_dir().join("state.sqlite.lock")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockShared).unwrap();
    let t = std::time::Instant::now();
    let (c, _, e) = r.raw(&["db", "migrate", "--lock-timeout", "1"], &[]);
    assert_eq!(c, 3, "{e}");
    assert!(t.elapsed() >= std::time::Duration::from_millis(900), "waited for the lock");
    assert!(e.contains("not started") && e.contains("in use") && e.contains("the database is unchanged"), "{e}");
    assert_eq!(r.version(), 3);
    assert!(r.backups().is_empty());
    assert!(r.status_file().is_none(), "a refusal is not recorded as a failure");
    drop(lock);
    let after: Vec<_> = r.listing().into_iter().filter(|(n, _, _)| n != "state.sqlite.lock").collect();
    assert_eq!(after, before);
    // A job recorded `running` by a live process (a binary that predates the lock) also blocks.
    let me = std::process::id();
    let start = imvscan::platform::process_stat(me).unwrap().unwrap().start_ticks as i64;
    r.db()
        .execute(
            "INSERT INTO scans(id, started_at, started_unix, status, pid, boot_id, proc_start, mode, roots) \
             VALUES ('SCAN-RUNNING', '2026-12-02T00:00:00.000Z', 1796169600, 'running', ?1, ?2, ?3, 'portable', '[]')",
            rusqlite::params![me, imvscan::state::boot_id(), start],
        )
        .unwrap();
    let (c, _, e) = r.raw(&["db", "migrate", "--lock-timeout", "1"], &[]);
    assert_eq!(c, 3, "{e}");
    assert!(e.contains("scan job SCAN-RUNNING is running"), "{e}");
    assert_eq!(r.version(), 3);
    assert!(r.backups().is_empty());
}

#[test]
fn a_failed_migration_rolls_back_keeps_the_backup_and_is_visible_until_a_later_success() {
    let r = Root::new("fail");
    r.v3_fixture();
    let (c, _, e) = r.raw(&["db", "migrate", "--if-needed"], &[("IMVSCAN_FAULT", "error:state_migrate_step")]);
    assert_eq!(c, 4, "operational failure (ADR-058): {e}");
    let b = r.backups();
    assert_eq!(b.len(), 1);
    assert!(e.contains("failed and was rolled back") && e.contains(b[0].to_str().unwrap()), "{e}");
    assert_eq!(r.version(), 3, "original intact");
    assert_eq!(quick_check(&r.db_path()), "ok");
    assert_eq!(Root::v3_row(&r.db_path()), expected_v3_row());
    let st = r.status_file().expect("failure recorded");
    assert_eq!((st["state"].as_str(), st["backup"].as_str()), (Some("MIGRATION_FAILED"), b[0].to_str()));
    assert!(st["reason"].as_str().unwrap().contains("injected failure"), "{st}");
    // Read-only commands show it without migrating.
    // A failed migration blocks scanning: health is FAIL (exit 3), never a false OK or WARN.
    let (c, v, _) = r.json(&["report", "health", "--json"], &[]);
    assert_eq!(c, 3);
    assert_eq!(v["status"], "fail");
    assert_eq!(v["migration"]["state"], "MIGRATION_FAILED");
    let sd = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "state_database").unwrap().clone();
    assert_eq!(sd["level"], "fail", "{sd}");
    let d = sd["detail"].as_str().unwrap().to_string();
    assert!(d.contains("MIGRATION_FAILED") && d.contains(b[0].to_str().unwrap()) && d.contains("injected failure"), "{d}");
    let (_, o, _) = r.raw(&["metrics", "show"], &[]);
    assert_eq!(prom_value(&o, "imvscan_state_migration_failed"), Some(1.0), "{o}");
    let (_, o, _) = r.raw(&["status"], &[]);
    assert!(o.contains("MIGRATION_FAILED"), "{o}");
    // The same failure on the automatic path (scan): exit 4, nothing scanned as complete.
    let (c, e) = r.scan(&[("IMVSCAN_FAULT", "error:state_migrate_step")]);
    assert_eq!(c, 4, "{e}");
    assert_eq!(r.version(), 3);
    // A later successful migration clears it.
    let (c, e) = r.scan(&[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(r.version(), DB_SCHEMA_VERSION);
    assert_eq!(r.status_file().unwrap()["state"], "MIGRATED");
    let (_, o, _) = r.raw(&["metrics", "show"], &[]);
    assert_eq!(prom_value(&o, "imvscan_state_migration_failed"), Some(0.0), "{o}");
    assert_eq!(prom_value(&o, "imvscan_state_migration_pending"), Some(0.0), "{o}");
}

#[test]
fn changed_data_is_caught_before_commit_and_rolled_back() {
    let r = Root::new("tamper");
    r.v3_fixture();
    let (c, _, e) = r.raw(&["db", "migrate"], &[("IMVSCAN_FAULT", "error:state_migrate_tamper")]);
    assert_eq!(c, 4, "{e}");
    assert!(e.contains("scan records changed"), "{e}");
    assert_eq!(r.version(), 3);
    assert_eq!(Root::v3_row(&r.db_path()), expected_v3_row());
}

#[test]
fn a_crash_mid_migration_leaves_the_original_and_the_next_run_migrates_it() {
    let r = Root::new("kill");
    r.v3_fixture();
    let (c, _, e) = r.raw(&["db", "migrate"], &[("IMVSCAN_FAULT", "kill:state_migrate_step")]);
    assert_eq!(c, -1, "killed by SIGKILL: {e}");
    assert_eq!(r.version(), 3);
    assert_eq!(quick_check(&r.db_path()), "ok");
    assert_eq!(Root::v3_row(&r.db_path()), expected_v3_row());
    let (c, v, e) = r.json(&["db", "migrate"], &[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!((v["migrated"].as_bool(), v["from"].as_i64(), v["to"].as_i64()), (Some(true), Some(3), Some(DB_SCHEMA_VERSION)));
    assert_eq!(Root::v3_row(&r.db_path()), expected_v3_row());
    assert_eq!(r.backups().len(), 2, "the crashed attempt's backup is kept, a new one taken");
    let (c, v, _) = r.json(&["db", "migrate", "--if-needed"], &[]);
    assert_eq!((c, v["migrated"].as_bool()), (0, Some(false)), "idempotent");
}

#[test]
fn not_enough_free_space_refuses_before_any_backup() {
    let r = Root::new("space");
    r.v3_fixture();
    let (c, _, e) = r.raw(&["db", "migrate"], &[("IMVSCAN_FAULT", "error:state_migrate_free_space")]);
    assert_eq!(c, 4, "{e}");
    assert!(e.contains("not enough free space") && e.contains("the database is unchanged"), "{e}");
    assert!(r.backups().is_empty());
    assert_eq!(r.version(), 3);
    let st = r.status_file().expect("recorded");
    assert_eq!((st["state"].as_str(), st["backup"].as_str()), (Some("MIGRATION_FAILED"), None));
}

/// The plan says what the migration then does, and why it cannot start; it writes nothing, not even a lock file.
#[test]
fn a_plan_shows_the_steps_and_what_blocks_them_and_writes_nothing() {
    let r = Root::new("plan");
    let plan = |env: &[(&str, &str)]| {
        let (c, v, e) = r.json(&["db", "migrate", "--plan"], env);
        assert_eq!(c, if v["ready"] == true { 0 } else { 3 }, "{v} {e}");
        v
    };
    let v = plan(&[]);
    assert_eq!((&v["needed"], &v["current_schema"], &v["ready"]), (&Value::Bool(false), &Value::Null, &Value::Bool(true)));
    assert!(!r.db_path().exists(), "nothing created");
    r.v3_fixture();
    let before = r.listing();
    let v = plan(&[]);
    assert_eq!((&v["needed"], &v["ready"], v["current_schema"].as_i64()), (&Value::Bool(true), &Value::Bool(true), Some(3)), "{v}");
    let steps = v["steps"].as_array().unwrap();
    assert_eq!((steps.len() as i64, steps[0]["from"].as_i64()), (DB_SCHEMA_VERSION - 3, Some(3)));
    assert_eq!(steps.last().unwrap()["to"].as_i64(), Some(DB_SCHEMA_VERSION));
    assert_eq!((v["rows"]["scans"].as_i64(), v["preconditions"]["exclusive_lock_obtainable"].as_bool()), (Some(1), Some(true)), "{v}");
    let blocked = |v: &Value, what: &str| {
        let b = v["blocked_by"].as_array().unwrap();
        assert!(v["ready"] == false && b.len() == 1 && b[0].as_str().unwrap().contains(what), "{what}: {v}");
    };
    if cfg!(debug_assertions) {
        blocked(&plan(&[("IMVSCAN_FAULT", "error:state_migrate_free_space")]), "not enough free space");
    }
    assert_eq!(r.listing(), before, "no lock, backup or status file");
    let (c, _, _) = r.raw(&["db", "migrate", "--plan", "--if-needed"], &[]);
    assert_eq!(c, 3, "a plan and an order exclude each other");
    // The lock of a scan, seen without touching it.
    let lock = fs::File::create(r.db_dir().join("state.sqlite.lock")).unwrap();
    assert_eq!(plan(&[])["ready"], true, "a lock file that nobody holds");
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockShared).unwrap();
    blocked(&plan(&[]), "in use");
    drop(lock);
    let me = std::process::id();
    let start = imvscan::platform::process_stat(me).unwrap().unwrap().start_ticks as i64;
    let row = |id: &str, start: i64| {
        r.db()
            .execute(
                "INSERT INTO scans(id, started_at, started_unix, status, pid, boot_id, proc_start, mode, roots) \
                 VALUES (?4, '2026-12-02T00:00:00.000Z', 1796169600, 'running', ?1, ?2, ?3, 'portable', '[]')",
                rusqlite::params![me, imvscan::state::boot_id(), start, id],
            )
            .unwrap();
    };
    row("SCAN-GONE", start + 1);
    let v = plan(&[]);
    assert_eq!((&v["ready"], v["preconditions"]["interrupted_scans"].as_i64()), (&Value::Bool(true), Some(1)), "{v}");
    row("SCAN-RUNNING", start);
    let v = plan(&[]);
    blocked(&v, "SCAN-RUNNING");
    assert_eq!(v["preconditions"]["active_jobs"], serde_json::json!(["SCAN-RUNNING"]));
    r.db().execute("DELETE FROM scans WHERE id = 'SCAN-RUNNING'", []).unwrap();
    // What was planned is what happens.
    let (c, m, e) = r.json(&["db", "migrate"], &[]);
    assert_eq!((c, &m["from"], &m["to"]), (0, &v["current_schema"], &v["target_schema"]), "{e}");
    let v = plan(&[]);
    assert_eq!((&v["needed"], &v["steps"], &v["preconditions"]), (&Value::Bool(false), &serde_json::json!([]), &Value::Null), "{v}");
    r.db().pragma_update(None, "user_version", DB_SCHEMA_VERSION + 1).unwrap();
    blocked(&plan(&[]), "is newer than this build supports");
}

#[test]
fn if_needed_is_a_no_op_without_a_database_or_on_a_current_one() {
    let r = Root::new("noop");
    let (c, v, e) = r.json(&["db", "migrate", "--if-needed"], &[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!((v["migrated"].as_bool(), v["reason"].as_str()), (Some(false), Some("no state database")));
    assert!(!r.db_path().exists(), "nothing created");
    let (c, e) = r.scan(&[]);
    assert_eq!(c, 0, "{e}");
    let before = r.listing();
    let (c, v, e) = r.json(&["db", "migrate", "--if-needed"], &[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!((v["migrated"].as_bool(), v["reason"].as_str()), (Some(false), Some("already current")));
    assert_eq!(r.listing(), before, "no lock, backup or status file written, database untouched");
    assert!(r.backups().is_empty());
}

#[test]
fn retention_keeps_the_newest_backups_only() {
    let r = Root::new("keep");
    r.v3_fixture();
    for d in 1..=6 {
        r.w(&format!("var/lib/imvscan/db/state.sqlite.v2-2026010{d}T000000Z.bak"), b"old");
    }
    r.w("var/lib/imvscan/db/unrelated.bak", b"keep me");
    let (c, v, e) = r.json(&["db", "migrate"], &[]);
    assert_eq!(c, 0, "{e}");
    let retired: Vec<&str> = v["retired_backups"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    assert_eq!(retired.len(), 2, "{retired:?}");
    assert!(retired.iter().all(|p| p.ends_with("20260101T000000Z.bak") || p.ends_with("20260102T000000Z.bak")), "{retired:?}");
    let names: Vec<String> = r.backups().iter().map(|p| p.file_name().unwrap().to_str().unwrap().to_string()).collect();
    assert_eq!(names.iter().filter(|n| n.starts_with("state.sqlite.v")).count(), imvscan::state::migrate::MIGRATION_BACKUPS_KEPT);
    assert!(names.contains(&"unrelated.bak".to_string()));
}

/// Recovery after an upgrade: the newer build's backup (stable name, recorded in the status
/// file) is restored together with a package downgrade; a binary of the backup's schema then
/// opens it. Simulated here with the current build as the "older" one.
#[test]
fn a_newer_schema_is_refused_unchanged_and_the_recorded_backup_restores_service() {
    let r = Root::new("newer");
    let (c, e) = r.scan(&[]);
    assert_eq!(c, 0, "{e}");
    let scans_before: i64 = r.db().query_row("SELECT COUNT(*) FROM scans", [], |x| x.get(0)).unwrap();
    // A newer build migrated it to v(N+1) after a backup at schema vN, as this build does.
    let backup = r.db_dir().join(format!("state.sqlite.v{DB_SCHEMA_VERSION}-20270101T000000Z.bak"));
    r.db().execute("VACUUM INTO ?1", [backup.to_str().unwrap()]).unwrap();
    r.db().pragma_update(None, "user_version", DB_SCHEMA_VERSION + 1).unwrap();
    // (A writing command's read-write open may create and remove the -wal/-shm files.)
    let main_files = |l: Vec<(String, u64, i64)>| -> Vec<(String, u64, i64)> {
        l.into_iter().filter(|(n, _, _)| !n.ends_with("-wal") && !n.ends_with("-shm")).collect()
    };
    let newer = main_files(r.listing());
    // This (older) build refuses it without any change and names the matching backup.
    let (c, e) = r.scan(&[]);
    assert_eq!(c, 3, "{e}");
    assert!(e.contains("newer than this build supports") && e.contains(backup.to_str().unwrap()), "{e}");
    assert!(e.contains("first restore the matching backup") && e.contains("then install the package"), "{e}");
    let (c, _, e) = r.raw(&["db", "migrate", "--if-needed"], &[]);
    assert_eq!(c, 3, "never downgraded: {e}");
    assert_eq!(main_files(r.listing()), newer, "nothing changed");
    // Restore (the operator procedure): stop, replace the database and its log with the backup.
    for ext in ["-wal", "-shm"] {
        let _ = fs::remove_file(r.db_dir().join(format!("state.sqlite{ext}")));
    }
    fs::copy(&backup, r.db_path()).unwrap();
    fs::set_permissions(r.db_path(), fs::Permissions::from_mode(0o600)).unwrap();
    let (c, v, e) = r.json(&["db", "info"], &[]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(v["schema_version"], DB_SCHEMA_VERSION);
    let (c, e) = r.scan(&[]);
    assert_eq!(c, 0, "{e}");
    let scans_after: i64 = r.db().query_row("SELECT COUNT(*) FROM scans", [], |x| x.get(0)).unwrap();
    assert_eq!(scans_after, scans_before + 1, "history from the backup kept");
}

/// Every step on the way to the current schema starts from what the builds before it left: nothing that was
/// recorded is lost, and what was not recorded stays unknown.
#[test]
fn a_database_of_schema_4_and_of_schema_5_reaches_the_current_one() {
    for (from, suspicious) in [(4, None), (5, Some(2))] {
        let r = Root::new(&format!("from-v{from}"));
        r.fixture_of(from);
        let (c, _, e) = r.raw(&["db", "migrate"], &[]);
        assert_eq!((c, r.version()), (0, DB_SCHEMA_VERSION), "{from}: {e}");
        let row: (Option<i64>, Option<i64>, i64, String) = r
            .db()
            .query_row("SELECT files_suspicious, files_test, files_scanned, policy FROM scans WHERE id = 'SCAN-V3-1'", [], |x| {
                Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?))
            })
            .unwrap();
        assert_eq!(row, (suspicious, None, 9, "p".to_string()), "from {from}");
        let backups = r.backups();
        assert_eq!(backups.len(), 1, "one backup: {backups:?}");
        assert!(backups[0].file_name().unwrap().to_str().unwrap().starts_with(&format!("state.sqlite.v{from}-")), "{backups:?}");
    }
}
