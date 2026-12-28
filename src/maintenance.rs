// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: What is due between scans: settle dead scans, name failures once, retention at most once a day
// Implements: ADR-062
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — maintenance between scans
// =============================================================================
//! A scan that was killed tells nobody. Without another scan its record would stay `running` and its failure unsaid.
//!
//! * Dead scans are settled by the caller, with the step that a scan makes at its start ([`Db::recover_interrupted`]). A scan that
//!   lives, or that cannot be proven dead, is not touched.
//! * [`look`] only reads. [`remember`] is called after the notice was given: a crash between the two repeats a notice, and
//!   none is lost.
//! * The memory is a few whole numbers in the table `meta`. An older version ignores them, so the schema does not change.
//! * The cause of a kill is not known here, only that the process is gone.

use std::path::Path;

use crate::config::Config;
use crate::platform::paths::{Paths, TrustPolicy};
use crate::platform::{TryLock, failure};
use crate::reporting::command;
use crate::state::{Db, DbFile, JobLiveness, StateError, job_liveness, postponed};

/// The newest audit row whose failure was named.
const SEEN: &str = "maintenance_audit_seen";
/// End of the completed scan after which "no new scan" was named; 0: there was none.
const LATE: &str = "maintenance_late_after";
/// End of the completed scan whose missing report was named.
const MISSING: &str = "maintenance_report_missing";
const RETENTION: &str = "maintenance_retention_unix";
/// The last run that came to its end.
const RUN: &str = "maintenance_run_unix";

const HOUR: i64 = 3600;
/// Retention at most this often: a limit of this step, not a promise.
const RETENTION_EVERY: i64 = 24 * HOUR;
/// An hourly timer that has not run for so long does not work.
const SILENT_AFTER: i64 = 3 * HOUR;

/// Whether there is something to maintain. Asked before the database is opened, because opening would create a missing one.
#[derive(Debug, PartialEq, Eq)]
pub enum Prior {
    Ready,
    /// There was never a scan with a record.
    Nothing,
    /// There is no database, but metrics of an earlier one.
    Lost,
}

pub fn prior(paths: &Paths) -> Result<Prior, StateError> {
    // Preparing the rules publishes metrics too, before there is any database.
    let earlier = || crate::metrics::read_publish_state(paths).is_some_and(|m| m.state_sequence > 0 || m.state_epoch != (0, 0));
    Ok(match crate::state::inspect(&paths.db_file())? {
        DbFile::Absent if earlier() => Prior::Lost,
        DbFile::Absent => Prior::Nothing,
        // A damaged file is named by the one who opens it.
        _ => Prior::Ready,
    })
}

/// What [`run`] hands to its caller while it works, each one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line<'a> {
    /// A new failure.
    Warning(&'a str),
    Note(&'a str),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Done {
    /// New failures, all of them given to the caller.
    pub failures: usize,
    /// Reports removed by the retention. None: it was not due.
    pub removed: Option<usize>,
    /// Steps that did not work; the others were done.
    pub broken: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    Done(Done),
    /// Nothing to maintain, and why.
    Nothing(&'static str),
    /// Another run is active. Nothing was done.
    Busy,
}

/// One run. A step of a scan that lives is never disturbed. `say` is called before anything is remembered, so a crash in between
/// repeats a line.
pub fn run(p: &Paths, cfg: &Config, within: Option<u32>, now: i64, say: &mut dyn FnMut(Line<'_>)) -> Result<End, StateError> {
    if !cfg.state.enabled {
        // Without records a missing scan cannot be seen. Who asked to be told about one must not read "nothing to do".
        if within.is_some() {
            return Err(StateError::prerequisite(
                "the scan history is switched off (state.enabled = false), so it is not known whether a scan has completed. Switch it on \
                 (state.enabled = true), or leave out --expect-scan-within"
                    .into(),
            ));
        }
        return Ok(End::Nothing("the scan history is switched off (state.enabled = false)"));
    }
    let file = p.db_file();
    match prior(p)? {
        Prior::Ready => {}
        Prior::Nothing => return Ok(End::Nothing("there was no scan with a record yet")),
        Prior::Lost => {
            return Err(StateError::prerequisite(format!(
                "the state database {} is missing, but there was one before. The scan history is lost or was moved. Nothing was created",
                file.display()
            )));
        }
    }
    // Before the lock: its directory can be below the state directory.
    crate::state::refuse_network(&p.db_dir)?;
    let io = |e: String| StateError::io(format!("the lock of the maintenance cannot be used: {e}"));
    crate::platform::ensure_dir(&p.locks, crate::platform::DIR_MODE, &TrustPolicy::for_process()).map_err(|e| io(e.to_string()))?;
    let lock = p.locks.join("maintenance.lock");
    let _held = match crate::platform::try_lock_exclusive(&lock).map_err(|e| io(format!("{}: {e}", lock.display())))? {
        TryLock::Held(f) => f,
        TryLock::Busy(_) => return Ok(End::Busy),
    };
    // A timer must not start a migration.
    let version = crate::state::migrate::schema_version(&file)?;
    if version < crate::state::DB_SCHEMA_VERSION {
        return Err(StateError::prerequisite(crate::state::migration_pending(&file, version)));
    }
    let mut db = Db::open(&file)?;
    begin(&db)?;
    let mut staged = Vec::new();
    // What they found is said by `look`, from the audit rows.
    crate::scanjob::settle_dead(p, &mut db, &mut staged)?;
    let found = look(&db, within, now)?;
    found.warnings.iter().for_each(|t| say(Line::Warning(t)));
    staged.iter().chain(&found.notes).for_each(|t| say(Line::Note(t)));
    failure::fault_point("maintenance_said");
    remember(&db, &found)?;
    let mut done = Done { failures: found.warnings.len(), ..Done::default() };
    if retention_due(&db, now)? {
        match crate::scanjob::retention(p, cfg, &mut db, now) {
            Ok(n) => {
                retention_done(&db, now)?;
                done.removed = Some(n);
            }
            Err(e) => done.broken.push(format!("old records were not removed: {e}")),
        }
    }
    if let Err(e) = crate::metrics::publish(p, &cfg.metrics, &crate::metrics::build(p, Some(&db), &crate::state::now())) {
        done.broken.push(format!("the metrics were not published: {e}"));
    }
    finished(&db, now)?;
    Ok(End::Done(done))
}

/// What one run has to say.
#[derive(Debug, Default)]
pub struct Found {
    /// New failures, each one line.
    pub warnings: Vec<String>,
    /// No failure, but worth a line.
    pub notes: Vec<String>,
    memory: Vec<(&'static str, i64)>,
}

/// Before the first run: failures of the time before it are not new. Must come before dead scans are settled.
pub fn begin(db: &Db) -> Result<(), StateError> {
    if db.meta(SEEN)?.is_none() {
        db.set_meta(SEEN, db.newest_audit_id()?)?;
    }
    Ok(())
}

/// The text for one audit row; none: it is no failure of a scan.
fn failure(action: &str, detail: &str) -> Option<Vec<String>> {
    let d: serde_json::Value = serde_json::from_str(detail).unwrap_or_default();
    let of = |k: &str| d[k].as_str().unwrap_or("not recorded");
    let id = of("scan_id");
    let first = match action {
        "scan_interrupted_recovered" => format!(
            "scan {id} ended without a result: {}. It was killed or crashed, for example because memory ran out. Not every file was \
             checked. Next: imvscan status",
            of("reason")
        ),
        "scan_interrupted" => {
            format!("scan {id} was stopped before every file was checked ({}). Next: imvscan status", of("reason"))
        }
        "scan_failed" => {
            let code = d["exit_code"].as_i64().map_or("unknown".into(), |c| c.to_string());
            format!("scan {id} failed (exit {code}): {}. Next: imvscan doctor", of("reason"))
        }
        _ => return None,
    };
    let saved = d["files_with_saved_findings"].as_u64().unwrap_or(0);
    Some([Some(first), alert(id, saved)].into_iter().flatten().collect())
}

/// Names the findings of a scan that ended without a report.
pub fn alert(id: &str, saved: u64) -> Option<String> {
    (saved > 0).then(|| {
        format!(
            "ALERT: scan {id} ended without a report, and not every file was checked. It had saved findings in {saved} file(s): \
             `{}`",
            command("imvscan report detections", id, "SCAN")
        )
    })
}

/// Everything since the last run. `within`: hours in which a scan is expected to complete; iMVScan does not know the schedule.
pub fn look(db: &Db, within: Option<u32>, now: i64) -> Result<Found, StateError> {
    let mut f = Found::default();
    let seen = db.meta(SEEN)?.unwrap_or(0);
    let mut postponed = false;
    for (id, action, detail) in db.audit_after(seen)? {
        postponed |= action == postponed::ACTION;
        f.warnings.extend(failure(&action, &detail).into_iter().flatten());
        f.memory.retain(|m| m.0 != SEEN);
        f.memory.push((SEEN, id));
    }
    // One line for all of them. Later attempts for the same reason only raise the number that status shows.
    if postponed && let Some(open) = postponed::open(db)? {
        f.warnings.push(open.text());
    }
    let mut lives = false;
    for r in db.running_scans()? {
        match job_liveness(&r) {
            JobLiveness::Running => lives = true,
            JobLiveness::Unknown(why) => {
                lives = true;
                f.notes.push(format!("Scan {} is recorded as running, but it cannot be verified: {why}. Nothing was changed", r.id));
            }
            // It died after the settling; the next run names it.
            JobLiveness::Stale(_) => {}
        }
    }
    let last = db.newest_complete()?;
    if let Some((id, end, Some(report))) = &last
        && Path::new(report).try_exists().is_ok_and(|there| !there)
        && db.meta(MISSING)? != Some(*end)
    {
        f.warnings.push(format!("the report of scan {id} is missing: {report}. Scan again to get a new one"));
        f.memory.push((MISSING, *end));
    }
    if let Some(h) = within.filter(|_| !lives) {
        let end = last.as_ref().map(|l| l.1);
        let since = match end {
            Some(t) => t,
            None => db.meta("created_unix")?.unwrap_or(now),
        };
        if now - since > i64::from(h) * HOUR && db.meta(LATE)? != Some(end.unwrap_or(0)) {
            f.warnings.push(late_text((now - since) / HOUR, h));
            f.memory.push((LATE, end.unwrap_or(0)));
        }
    }
    Ok(f)
}

fn late_text(hours: i64, within: u32) -> String {
    format!(
        "no scan has completed for {hours} hours (expected within {within}). Check your own scan job, for example in cron. iMVScan \
         schedules no scan"
    )
}

/// After the notice was given.
pub fn remember(db: &Db, f: &Found) -> Result<(), StateError> {
    f.memory.iter().try_for_each(|(k, v)| db.set_meta(k, *v))
}

/// Whether records are to be removed now. A clock that was set back does not stop it for ever.
pub fn retention_due(db: &Db, now: i64) -> Result<bool, StateError> {
    Ok(db.meta(RETENTION)?.is_none_or(|t| now - t >= RETENTION_EVERY || t > now))
}

pub fn retention_done(db: &Db, now: i64) -> Result<(), StateError> {
    db.set_meta(RETENTION, now)
}

/// This run came to its end.
pub fn finished(db: &Db, now: i64) -> Result<(), StateError> {
    db.set_meta(RUN, now)
}

/// For `doctor` and `status`: what was named and still holds, until a scan completes. A dead or failed scan is seen in its record.
pub fn still_open(db: &Db) -> Result<Option<String>, StateError> {
    let end = db.newest_complete()?.map_or(0, |l| l.1);
    Ok((db.meta(LATE)? == Some(end)).then(|| "no scan has completed in the time that maintenance was told to expect".to_string()))
}

/// End of the last run. None: there was none.
pub fn last_run(db: &Db) -> Result<Option<i64>, StateError> {
    db.meta(RUN)
}

/// The timer is on, but no run was ever recorded. `on`: since when it is on. Without a database there was nothing to maintain, so
/// the time counts from the later of the two.
pub fn never_ran(db: &Db, on: i64, db_made: i64, now: i64) -> Result<bool, StateError> {
    Ok(db.meta(RUN)?.is_none() && now - on.max(db_made) > SILENT_AFTER)
}

/// For `doctor`: the timer is on, but nothing runs any more. None: in order, or it never ran: see [`never_ran`].
pub fn silent(db: &Db, now: i64) -> Result<Option<i64>, StateError> {
    Ok(db.meta(RUN)?.filter(|t| now - t > SILENT_AFTER))
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::*;
    use crate::private_dir::PrivateDir;

    const NOW: i64 = 1_800_000_000;

    fn db(d: &PrivateDir) -> Db {
        Db::open(&d.join("state.sqlite")).unwrap()
    }
    /// A completed scan that ended at `end`, with a report at `report`.
    fn complete(db: &Db, id: &str, end: i64, report: Option<&Path>) {
        let report = report.map(|p| p.display().to_string());
        db.conn
            .execute(
                "INSERT INTO scans(id, started_at, started_unix, completed_unix, status, pid, boot_id, mode, roots, report_path) \
                 VALUES (?1, 'x', ?2, ?2, 'complete', 1, 'b', 'system', '[]', ?3)",
                params![id, end, report],
            )
            .unwrap();
    }
    /// One run: what it says, and then it remembers.
    fn run(db: &mut Db, within: Option<u32>, now: i64) -> Vec<String> {
        begin(db).unwrap();
        db.recover_interrupted().unwrap();
        let f = look(db, within, now).unwrap();
        remember(db, &f).unwrap();
        f.warnings
    }
    fn dead(db: &mut Db, id: &str) {
        db.begin_scan(id, "x", NOW, None, "system", &[]).unwrap();
        db.conn.execute("UPDATE scans SET boot_id = 'an-earlier-boot' WHERE id = ?1", [id]).unwrap();
    }

    #[test]
    fn every_failure_is_named_once() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        // Before the first run: known, not new.
        db.begin_scan("SCAN-old", "x", NOW, None, "system", &[]).unwrap();
        assert!(db.fail_scan("SCAN-old", "an old reason", 4).unwrap());
        assert!(run(&mut db, None, NOW).is_empty());

        dead(&mut db, "SCAN-dead");
        db.begin_scan("SCAN-bad", "x", NOW, None, "system", &[]).unwrap();
        assert!(db.fail_scan("SCAN-bad", "a new reason", 3).unwrap());
        let said = run(&mut db, None, NOW);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said.iter().any(|t| t.contains("SCAN-dead ended without a result: recorded during an earlier boot")), "{said:?}");
        assert!(said.iter().any(|t| t.contains("SCAN-bad failed (exit 3): a new reason")), "{said:?}");
        assert_eq!(db.scan("SCAN-dead").unwrap().unwrap().status, "interrupted");
        assert!(run(&mut db, None, NOW).is_empty());
    }

    /// The first run settles a scan that died before it, and names it: nobody has said it yet.
    #[test]
    fn the_first_run_names_a_scan_that_it_finds_dead() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        dead(&mut db, "SCAN-dead");
        assert_eq!(run(&mut db, None, NOW).len(), 1);
    }

    /// The memory is an id of the audit table, so an id must never come twice, not even when old rows are gone.
    #[test]
    fn a_new_failure_is_named_after_old_audit_rows_were_removed() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        begin(&db).unwrap();
        for id in ["SCAN-1", "SCAN-2"] {
            dead(&mut db, id);
            assert_eq!(run(&mut db, None, NOW).len(), 1);
        }
        assert!(db.conn.execute("DELETE FROM audit", []).unwrap() >= 2);
        dead(&mut db, "SCAN-3");
        assert_eq!(run(&mut db, None, NOW).len(), 1);
    }

    #[test]
    fn postponed_scans_are_named_in_one_line_and_never_count_as_completed() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        begin(&db).unwrap();
        db.conn.execute("UPDATE meta SET value = ?1 WHERE key = 'created_unix'", [NOW - 100 * HOUR]).unwrap();
        for i in 0..50 {
            postponed::record(&d.join("state.sqlite"), "slot", Some("SCAN-1"), &["/home".into()], NOW - 60 + i).unwrap();
        }
        let said = run(&mut db, Some(26), NOW);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("50 scans were postponed") && said[1].contains("no scan has completed for 100 hours"), "{said:?}");
        assert!(run(&mut db, Some(26), NOW).is_empty());
        // The same again is no news, another directory is.
        let again = |dir: &str| postponed::record(&d.join("state.sqlite"), "slot", Some("SCAN-1"), &[dir.into()], NOW).unwrap();
        assert!(again("/home") && run(&mut db, Some(26), NOW).is_empty());
        assert!(again("/srv"));
        let said = run(&mut db, Some(26), NOW);
        assert!(said.len() == 1 && said[0].contains("/srv"), "{said:?}");
    }

    #[test]
    fn a_notice_that_was_not_remembered_comes_again() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        begin(&db).unwrap();
        dead(&mut db, "SCAN-dead");
        db.recover_interrupted().unwrap();
        // The process ends here: the notice was given, but not remembered.
        assert_eq!(look(&db, None, NOW).unwrap().warnings.len(), 1);
        assert_eq!(run(&mut db, None, NOW).len(), 1);
        assert!(run(&mut db, None, NOW).is_empty());
    }

    #[test]
    fn a_living_scan_is_not_touched_and_no_scan_is_late_while_it_lives() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        complete(&db, "SCAN-1", NOW - 100 * HOUR, None);
        db.begin_scan("SCAN-lives", "x", NOW, None, "system", &[]).unwrap();
        assert!(run(&mut db, Some(26), NOW).is_empty());
        assert_eq!(db.scan("SCAN-lives").unwrap().unwrap().status, "running");
        // Its process exists, but nothing shows that it is the same one: named as not verified, and no failure.
        db.conn.execute("UPDATE scans SET proc_start = NULL WHERE id = 'SCAN-lives'", []).unwrap();
        let f = look(&db, Some(26), NOW).unwrap();
        assert!(f.warnings.is_empty() && f.notes.len() == 1 && f.notes[0].contains("cannot be verified"), "{f:?}");
        assert_eq!(db.scan("SCAN-lives").unwrap().unwrap().status, "running");
    }

    #[test]
    fn a_late_scan_is_named_once_until_one_completes() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        complete(&db, "SCAN-1", NOW, None);
        assert!(run(&mut db, Some(26), NOW + 26 * HOUR).is_empty(), "in time");
        assert!(run(&mut db, None, NOW + 1000 * HOUR).is_empty(), "nobody said what is expected");
        let said = run(&mut db, Some(26), NOW + 30 * HOUR);
        assert!(said.len() == 1 && said[0].contains("for 30 hours (expected within 26)"), "{said:?}");
        assert!(run(&mut db, Some(26), NOW + 31 * HOUR).is_empty());
        assert!(still_open(&db).unwrap().is_some());
        complete(&db, "SCAN-2", NOW + 32 * HOUR, None);
        assert!(still_open(&db).unwrap().is_none());
        assert_eq!(run(&mut db, Some(26), NOW + 60 * HOUR).len(), 1, "the next time is new");
    }

    /// Without any completed scan the age of the database counts.
    #[test]
    fn a_scan_that_never_came_is_late_too() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        let created = db.meta("created_unix").unwrap().unwrap();
        assert!(run(&mut db, Some(26), created + HOUR).is_empty());
        assert!(still_open(&db).unwrap().is_none());
        assert_eq!(run(&mut db, Some(26), created + 27 * HOUR).len(), 1);
        assert!(still_open(&db).unwrap().is_some());
    }

    #[test]
    fn a_missing_report_is_named_once() {
        let d = PrivateDir::new("maintenance");
        let mut db = db(&d);
        let report = d.join("SCAN-1.json");
        std::fs::write(&report, "{}").unwrap();
        complete(&db, "SCAN-1", NOW, Some(&report));
        assert!(run(&mut db, None, NOW).is_empty());
        std::fs::remove_file(&report).unwrap();
        let said = run(&mut db, None, NOW);
        assert!(said.len() == 1 && said[0].contains("the report of scan SCAN-1 is missing"), "{said:?}");
        assert!(run(&mut db, None, NOW).is_empty());
    }

    #[test]
    fn retention_runs_once_a_day() {
        let d = PrivateDir::new("maintenance");
        let db = db(&d);
        assert!(retention_due(&db, NOW).unwrap());
        retention_done(&db, NOW).unwrap();
        assert!(!retention_due(&db, NOW + RETENTION_EVERY - 1).unwrap());
        assert!(retention_due(&db, NOW + RETENTION_EVERY).unwrap());
        assert!(retention_due(&db, NOW - 10 * HOUR).unwrap(), "the clock was set back");
        assert_eq!(silent(&db, NOW).unwrap(), None);
        // Switched on, and never a run: not said at once, and not directly after the first scan made the database.
        let never = |on, made| never_ran(&db, on, made, NOW).unwrap();
        assert!(!never(NOW - SILENT_AFTER, 0) && !never(0, NOW - SILENT_AFTER));
        assert!(never(NOW - SILENT_AFTER - 1, 0) && never(0, NOW - SILENT_AFTER - 1));
        finished(&db, NOW).unwrap();
        assert!(!never(0, 0), "a run is recorded");
        assert_eq!(silent(&db, NOW + SILENT_AFTER).unwrap(), None);
        assert_eq!(silent(&db, NOW + SILENT_AFTER + 1).unwrap(), Some(NOW));
    }

    #[test]
    fn saved_findings_are_named_with_the_command_that_shows_them() {
        let detail = r#"{"scan_id":"SCAN-1","reason":"its process no longer exists","files_with_saved_findings":2}"#;
        let t = failure("scan_interrupted_recovered", detail).unwrap();
        assert!(t.len() == 2 && t[1].starts_with("ALERT: scan SCAN-1") && t[1].contains("imvscan report detections SCAN-1"), "{t:?}");
        assert_eq!(failure("retention", "{}"), None);
        // A detail that cannot be read is still a failure.
        assert_eq!(failure("scan_failed", "no json").unwrap().len(), 1);
    }
}
