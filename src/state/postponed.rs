// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Record of scans that were postponed (DEFERRED), until a later scan has completed
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — record of postponed scans
// =============================================================================
//! A postponed scan has no scan record, so nothing takes it for a scan that ran. It is a row of the audit table instead.
//!
//! * A job that tries again every minute must not fill the table: attempts for the same reason and the same running scan are one
//!   row with a number, for at most a day.
//! * It counts for each directory that was asked for, until a scan that started later has completed and had this directory or one
//!   above it. A scan of a directory above counts only if its report shows that it did not leave this one out, for example because
//!   it is another file system. What cannot be decided leaves the notice in place.
//! * [`settle`] writes down what was made good, before the retention removes the scan that shows it.
//! * The database is never created or migrated for this, and a busy one is not waited for: the caller says the same on stderr.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::early::{Gaps, below, gaps};
use super::{DB_SCHEMA_VERSION, Db, DbFile, ScanRow, StateError, inspect, migrate, uid};
use crate::platform::rfc3339_utc;

pub const ACTION: &str = "scan_deferred";
const DAY: i64 = 86_400;
/// So many directories are named in the line.
const NAMED: usize = 5;
/// The daily removal of old records can hold a large database for some seconds.
const WAIT: Duration = Duration::from_secs(10);

/// Attempts that are one row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub reason: String,
    /// The scan that was running.
    pub running_scan: Option<String>,
    /// Directories that were asked for and are not made good, each with the time of its last attempt.
    pub roots: BTreeMap<String, i64>,
    pub times: u64,
    pub first_unix: i64,
    pub last_unix: i64,
}

/// What is still open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Open {
    pub times: u64,
    pub first: String,
    pub last: String,
    /// Of the last attempt.
    pub reason: String,
    pub running_scan: Option<String>,
    /// Directories that no later scan has covered.
    pub roots: Vec<String>,
}

pub fn time(unix: i64) -> String {
    rfc3339_utc(std::time::UNIX_EPOCH + Duration::from_secs(unix.max(0) as u64))
}

/// Why, in words. The key is that of the message on stderr.
pub fn why(reason: &str, running: Option<&str>) -> String {
    match (reason, running) {
        ("slot" | "scope_overlap", Some(id)) => format!("scan {id} was running"),
        ("slot" | "scope_overlap", None) => "another scan was running".into(),
        ("disk", _) => "there was too little free disk space".into(),
        ("memory", _) => "there was too little memory".into(),
        ("pressure", _) => "the server was under heavy load".into(),
        _ => format!("reason {reason}"),
    }
}

impl Open {
    /// One line, however many there were.
    pub fn text(&self) -> String {
        let why = why(&self.reason, self.running_scan.as_deref());
        let mut roots = self.roots.iter().take(NAMED).cloned().collect::<Vec<_>>().join(", ");
        if self.roots.len() > NAMED {
            roots += &format!(" and {} more", self.roots.len() - NAMED);
        }
        match self.times {
            1 => format!("1 scan was postponed at {} and did not run: {why}. Not scanned since then: {roots}", self.last),
            n => format!(
                "{n} scans were postponed since {} and did not run, the last at {}: {why}. Not scanned since then: {roots}",
                self.first, self.last
            ),
        }
    }
}

/// Adds one attempt. An error changes nothing for the caller: the scan is postponed all the same. False: there is no database yet.
pub fn record(path: &Path, reason: &str, running_scan: Option<&str>, roots: &[PathBuf], now: i64) -> Result<bool, StateError> {
    if !matches!(inspect(path)?, DbFile::Present) {
        return Ok(false);
    }
    let lock = migrate::open_lock(path)?;
    if !migrate::lock_within(&lock, false, Duration::ZERO)? {
        return Err(StateError::prerequisite("the state database is being migrated".into()));
    }
    let version: i64 = Db::open_readonly(path)?.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version != DB_SCHEMA_VERSION {
        return Err(StateError::prerequisite("the state database has another version".into()));
    }
    let mut db = Db::open_existing(path)?;
    db.conn.busy_timeout(WAIT)?;
    add(&mut db, reason, running_scan, roots, now)?;
    Ok(true)
}

fn add(db: &mut Db, reason: &str, running_scan: Option<&str>, roots: &[PathBuf], now: i64) -> Result<(), StateError> {
    let roots: BTreeMap<String, i64> = roots.iter().map(|r| (r.to_string_lossy().into_owned(), now)).collect();
    // Reports are read before the write lock is taken. A directory that no open row names gets a row of its own: maintenance looks at
    // new rows only, and would not name it.
    let same = open_rows(db)?.into_iter().find(|(_, r)| {
        r.reason == reason
            && r.running_scan.as_deref() == running_scan
            && (0..DAY).contains(&(now - r.first_unix))
            && r.last_unix <= now
            && roots.keys().all(|k| r.roots.contains_key(k))
    });
    let tx = db.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match same {
        Some((id, mut r)) => {
            // Another process may have counted meanwhile.
            let stored: String = tx.query_row("SELECT detail FROM audit WHERE id = ?1", [id], |x| x.get(0))?;
            r.times = serde_json::from_str::<Row>(&stored).map_or(r.times, |s| s.times).saturating_add(1);
            r.last_unix = now;
            r.roots.extend(roots);
            put(&tx, id, &r)?;
        }
        None => {
            let running_scan = running_scan.map(Into::into);
            let row = Row { reason: reason.into(), running_scan, roots, times: 1, first_unix: now, last_unix: now };
            tx.execute(
                "INSERT INTO audit(ts, uid, action, detail) VALUES (?1, ?2, ?3, ?4)",
                params![time(now), uid(), ACTION, serde_json::json!(row).to_string()],
            )?;
        }
    }
    Ok(tx.commit()?)
}

fn put(c: &rusqlite::Connection, id: i64, row: &Row) -> Result<(), StateError> {
    c.execute("UPDATE audit SET detail = ?2 WHERE id = ?1", params![id, serde_json::json!(row).to_string()])?;
    Ok(())
}

/// Whether `scan` has made `root` good that was last asked for at `asked`. `known`: what each scan left out.
fn covers<'a>(scan: &'a ScanRow, root: &str, asked: i64, known: &mut HashMap<&'a str, Option<Gaps>>) -> bool {
    // A name that is not valid UTF-8 is stored with a substitute: two of them can look the same.
    if scan.started_unix <= asked || root.contains('\u{fffd}') {
        return false;
    }
    if scan.roots.iter().any(|r| r == root) {
        return true;
    }
    scan.roots.iter().any(|r| below(root, r))
        && known.entry(&scan.id).or_insert_with(|| gaps(scan)).as_ref().is_some_and(|g| !g.trees.iter().any(|t| below(root, t)))
}

/// The rows with a directory that no later scan has covered, newest first, only with these directories.
fn open_rows(db: &Db) -> Result<Vec<(i64, Row)>, StateError> {
    let mut st = db.conn.prepare("SELECT id, detail FROM audit WHERE action = ?1 ORDER BY id DESC")?;
    let rows = st.query_map([ACTION], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?.collect::<Result<Vec<_>, _>>()?;
    let mut rows: Vec<(i64, Row)> = rows.into_iter().filter_map(|(id, d)| Some((id, serde_json::from_str(&d).ok()?))).collect();
    rows.retain(|(_, r)| !r.roots.is_empty());
    let Some(oldest) = rows.iter().flat_map(|(_, r)| r.roots.values()).min().copied() else { return Ok(Vec::new()) };
    let scans: Vec<ScanRow> = db.scans_since(oldest)?.into_iter().filter(|s| s.status == "complete").collect();
    let mut known = HashMap::new();
    for (_, r) in &mut rows {
        r.roots.retain(|root, asked| !scans.iter().any(|s| covers(s, root, *asked, &mut known)));
    }
    rows.retain(|(_, r)| !r.roots.is_empty());
    Ok(rows)
}

/// Writes down which directories were made good. To be called before scan records are removed: they are the proof.
pub fn settle(db: &Db) -> Result<(), StateError> {
    let open: HashMap<i64, Row> = open_rows(db)?.into_iter().collect();
    let mut st = db.conn.prepare("SELECT id, detail FROM audit WHERE action = ?1")?;
    let rows = st.query_map([ACTION], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?.collect::<Result<Vec<_>, _>>()?;
    for (id, d) in rows {
        let Ok(mut r) = serde_json::from_str::<Row>(&d) else { continue };
        let before = r.roots.len();
        r.roots.retain(|root, _| open.get(&id).is_some_and(|o| o.roots.contains_key(root)));
        if r.roots.len() != before {
            put(&db.conn, id, &r)?;
        }
    }
    Ok(())
}

/// Everything that no later scan has made good; None: nothing.
pub fn open(db: &Db) -> Result<Option<Open>, StateError> {
    let rows = open_rows(db)?;
    // An older row can have the last attempt.
    let new = rows.iter().max_by_key(|(id, r)| (r.last_unix, *id));
    let (Some((_, new)), Some(first)) = (new, rows.iter().map(|(_, r)| r.first_unix).min()) else { return Ok(None) };
    let mut roots: Vec<String> = rows.iter().flat_map(|(_, r)| r.roots.keys().cloned()).collect();
    roots.sort();
    roots.dedup();
    Ok(Some(Open {
        times: rows.iter().fold(0, |n, (_, r)| n.saturating_add(r.times)),
        first: time(first),
        last: time(new.last_unix),
        reason: new.reason.clone(),
        running_scan: new.running_scan.clone(),
        roots,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    const NOW: i64 = 1_800_000_000;

    fn rows(db: &Db) -> i64 {
        db.conn.query_row("SELECT COUNT(*) FROM audit WHERE action = ?1", [ACTION], |r| r.get(0)).unwrap()
    }
    fn complete(db: &Db, id: &str, start: i64, roots: &[&str], report: Option<&Path>) {
        let sql = "INSERT INTO scans(id, started_at, started_unix, completed_unix, status, pid, boot_id, mode, roots, report_path) \
                   VALUES (?1, 'x', ?2, ?2, 'complete', 1, 'b', 'system', ?3, ?4)";
        let roots = serde_json::json!(roots).to_string();
        db.conn.execute(sql, params![id, start, roots, report.map(|p| p.display().to_string())]).unwrap();
    }
    /// The report of scan `id`; `other`: a file system that it did not enter.
    fn report(d: &PrivateDir, id: &str, other: Option<&str>) -> PathBuf {
        let dir = d.join("reports");
        std::fs::create_dir_all(&dir).unwrap();
        let excluded: Vec<_> = other.iter().map(|p| serde_json::json!({ "path": p, "reason": "other_mount" })).collect();
        let v = serde_json::json!({ "scan_id": id, "files": [], "scope_coverage": {
            "policy_excluded_by_reason": { "other_mount": excluded.len() }, "policy_excluded_paths": excluded,
            "policy_excluded_paths_truncated": false } });
        let p = dir.join(format!("{id}.json"));
        std::fs::write(&p, v.to_string()).unwrap();
        p
    }
    fn left(db: &Db) -> Vec<String> {
        open(db).unwrap().map(|o| o.roots).unwrap_or_default()
    }
    /// A database in which a scan of `roots` was postponed at NOW.
    fn postponed(d: &PrivateDir, roots: &[&str]) -> Db {
        let path = d.join("state.sqlite");
        let db = Db::open(&path).unwrap();
        record(&path, "slot", Some("SCAN-1"), &roots.iter().map(PathBuf::from).collect::<Vec<_>>(), NOW).unwrap();
        db
    }

    #[test]
    fn many_attempts_are_one_line_until_a_later_scan_has_completed() {
        let d = PrivateDir::new("postponed");
        let path = d.join("state.sqlite");
        let db = Db::open(&path).unwrap();
        assert_eq!(open(&db).unwrap(), None);
        let home = [PathBuf::from("/home")];
        for i in 0..600 {
            record(&path, "slot", Some("SCAN-1"), &home, NOW + i).unwrap();
        }
        let o = open(&db).unwrap().unwrap();
        assert_eq!((rows(&db), o.times, o.running_scan.as_deref()), (1, 600, Some("SCAN-1")));
        assert_eq!((o.first.as_str(), o.last.as_str()), (time(NOW).as_str(), time(NOW + 599).as_str()));
        assert!(o.text().contains("600 scans were postponed") && o.text().contains("scan SCAN-1 was running") && !o.text().contains('\n'));
        // The scan that was in the way ends: it does not make the others good.
        complete(&db, "SCAN-1", NOW - 10, &["/home"], None);
        assert_eq!(open(&db).unwrap().unwrap().times, 600);
        // Another reason, and another day, are rows of their own and still one line.
        record(&path, "disk", None, &home, NOW + 700).unwrap();
        record(&path, "disk", None, &home, NOW + 700 + DAY).unwrap();
        let o = open(&db).unwrap().unwrap();
        assert_eq!((rows(&db), o.times, o.reason.as_str(), o.first.as_str()), (3, 602, "disk", time(NOW).as_str()));
        // A later one completes: nothing is open, and the next attempt starts from one.
        complete(&db, "SCAN-2", NOW + 800 + DAY, &["/home"], None);
        assert_eq!(open(&db).unwrap(), None);
        record(&path, "disk", None, &home, NOW + 900 + DAY).unwrap();
        assert_eq!((rows(&db), open(&db).unwrap().unwrap().times), (4, 1));
        // Never a scan.
        assert_eq!(db.scans_since(0).unwrap().len(), 2);
    }

    #[test]
    fn only_a_scan_of_the_same_directory_or_one_above_ends_the_notice() {
        for (scanned, ends) in [("/srv/a", true), ("/srv", true), ("/", true), ("/srv/ab", false), ("/srv/a/b", false), ("/home", false)] {
            let d = PrivateDir::new("postponed");
            let db = postponed(&d, &["/srv/a"]);
            let r = report(&d, "SCAN-2", None);
            complete(&db, "SCAN-2", NOW + 1, &[scanned], Some(&r));
            assert_eq!(left(&db).is_empty(), ends, "{scanned}");
        }
        // The text /srv/a is the start of /srv/ab, but not its directory.
        let d = PrivateDir::new("postponed");
        let db = postponed(&d, &["/srv/ab"]);
        complete(&db, "SCAN-2", NOW + 1, &["/srv/a"], Some(&report(&d, "SCAN-2", None)));
        assert_eq!(left(&db), ["/srv/ab"]);
    }

    #[test]
    fn a_directory_that_no_scan_covered_stays_named() {
        let d = PrivateDir::new("postponed");
        let db = postponed(&d, &["/home", "/srv/a"]);
        complete(&db, "SCAN-2", NOW + 1, &["/srv/a"], None);
        assert_eq!(left(&db), ["/home"]);
        // Asked for again: only this directory waits for another scan.
        record(&d.join("state.sqlite"), "slot", Some("SCAN-1"), &["/home".into()], NOW + 5).unwrap();
        assert_eq!((left(&db), rows(&db)), (vec!["/home".to_string()], 1));
        complete(&db, "SCAN-3", NOW + 4, &["/home"], None);
        assert_eq!(left(&db), ["/home"], "it started before the last attempt");
        complete(&db, "SCAN-4", NOW + 6, &["/home"], None);
        assert!(left(&db).is_empty());
    }

    /// What the scan of a directory above left out, or did not say, is not covered.
    #[test]
    fn a_scan_above_counts_only_if_its_report_shows_that_it_was_there() {
        let d = PrivateDir::new("postponed");
        let db = postponed(&d, &["/home/a"]);
        complete(&db, "SCAN-2", NOW + 1, &["/"], Some(&report(&d, "SCAN-2", Some("/home"))));
        complete(&db, "SCAN-3", NOW + 2, &["/"], None);
        assert_eq!(left(&db), ["/home/a"]);
        complete(&db, "SCAN-4", NOW + 3, &["/"], Some(&report(&d, "SCAN-4", Some("/homes"))));
        assert!(left(&db).is_empty());
    }

    #[test]
    fn a_notice_does_not_come_back_when_the_scan_that_ended_it_is_removed() {
        let d = PrivateDir::new("postponed");
        let db = postponed(&d, &["/home", "/srv/a"]);
        complete(&db, "SCAN-2", NOW + 1, &["/srv/a"], None);
        settle(&db).unwrap();
        db.conn.execute("DELETE FROM scans", []).unwrap();
        assert_eq!(left(&db), ["/home"]);
    }

    /// Two different names can be stored as the same text.
    #[test]
    fn a_name_that_cannot_be_compared_stays_named() {
        let d = PrivateDir::new("postponed");
        let db = postponed(&d, &["/srv/\u{fffd}"]);
        complete(&db, "SCAN-2", NOW + 1, &["/srv/\u{fffd}"], None);
        assert_eq!(left(&db).len(), 1);
    }

    /// Nothing is created, repaired or waited for.
    #[test]
    fn without_a_usable_database_nothing_is_written() {
        let d = PrivateDir::new("postponed");
        let path = d.join("state.sqlite");
        assert!(!record(&path, "slot", None, &[], NOW).unwrap() && !path.exists());
        std::fs::write(&path, "no database, but longer than nothing").unwrap();
        let _ = record(&path, "slot", None, &[], NOW);
        assert_eq!(std::fs::read(&path).unwrap(), b"no database, but longer than nothing");
        std::fs::remove_file(&path).unwrap();
        let db = Db::open(&path).unwrap();
        db.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        let t = std::time::Instant::now();
        assert!(record(&path, "slot", None, &[], NOW).is_err());
        assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
        db.conn.execute_batch("ROLLBACK").unwrap();
        assert_eq!(rows(&db), 0);
    }

    /// Two directories in turn are two rows, however often they are asked for, and the last attempt is the one that is named.
    #[test]
    fn another_directory_is_a_row_of_its_own() {
        let d = PrivateDir::new("postponed");
        let path = d.join("state.sqlite");
        let db = Db::open(&path).unwrap();
        for i in 0..20 {
            assert!(record(&path, "slot", Some("SCAN-1"), &[["/home", "/srv"][i % 2].into()], NOW + i as i64).unwrap());
        }
        record(&path, "slot", Some("SCAN-1"), &["/home".into()], NOW + 30).unwrap();
        let o = open(&db).unwrap().unwrap();
        assert_eq!((rows(&db), o.times, o.roots), (2, 21, vec!["/home".to_string(), "/srv".into()]));
        assert_eq!((o.first, o.last), (time(NOW), time(NOW + 30)));
    }

    /// A clock that was set back gives a new row, not a negative time.
    #[test]
    fn a_clock_that_was_set_back_loses_nothing() {
        let d = PrivateDir::new("postponed");
        let path = d.join("state.sqlite");
        let db = Db::open(&path).unwrap();
        record(&path, "slot", None, &["/home".into()], NOW).unwrap();
        record(&path, "slot", None, &["/home".into()], NOW - 5000).unwrap();
        assert_eq!((rows(&db), open(&db).unwrap().unwrap().times), (2, 2));
    }
}
