// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Recorded update attempts of the signature providers (schema v7)
// Implements: ADR-037, ADR-059
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — update attempts in the state database
// =============================================================================
//! One row for each `feeds update`. It is written before anything is read, so an attempt that was killed is
//! seen, and completed at the end. Last attempt, last success and last new content are questions to
//! this table, not columns.
//!
//! Reasons are codes from a closed list ([`crate::generation::update`]). No path, no address and no text
//! of a server or parser is stored: they can contain a key or a piece of a rule.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::{Db, JobLiveness, StateError, boot_id, jobs::unix_now, now, process_liveness};

/// Attempts kept for each provider. The last success, new content and failure stay whatever their age.
pub const KEEP: i64 = 200;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeedUpdate {
    pub id: i64,
    pub started_at: String,
    /// Null: it is running, or it was killed.
    pub completed_at: Option<String>,
    /// `updated`, `unchanged`, `not_activated`, `deferred` or `failed`; for one that did not complete
    /// `downloaded` (its files wait to be applied), `running`, `killed` or `not_completed` (cannot be told).
    pub outcome: String,
    pub reason: Option<String>,
    /// How the files came: a way of the provider definition.
    pub mode: String,
    /// Result of each file, if they came one by one.
    pub databases: Option<serde_json::Value>,
    pub content_sha256: Option<String>,
    pub snapshot: Option<String>,
    pub generation_before: Option<String>,
    pub generation_after: Option<String>,
    pub rules_before: Option<i64>,
    pub rules_after: Option<i64>,
    /// `--accept-fewer` was given.
    pub accept_fewer: bool,
}

impl FeedUpdate {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        let outcome: Option<String> = r.get("outcome")?;
        let open = || -> rusqlite::Result<String> {
            Ok(match process_liveness(&r.get::<_, String>("boot_id")?, r.get("pid")?, r.get("proc_start")?) {
                JobLiveness::Running => "running",
                JobLiveness::Stale(_) => "killed",
                JobLiveness::Unknown(_) => "not_completed",
            }
            .into())
        };
        Ok(FeedUpdate {
            id: r.get("id")?,
            started_at: r.get("started_at")?,
            completed_at: r.get("completed_at")?,
            outcome: outcome.map_or_else(open, Ok)?,
            reason: r.get("reason")?,
            mode: r.get("mode")?,
            databases: r.get::<_, Option<String>>("databases")?.and_then(|s| serde_json::from_str(&s).ok()),
            content_sha256: r.get("content_sha256")?,
            snapshot: r.get("snapshot")?,
            generation_before: r.get("generation_before")?,
            generation_after: r.get("generation_after")?,
            rules_before: r.get("rules_before")?,
            rules_after: r.get("rules_after")?,
            accept_fewer: r.get("accept_fewer")?,
        })
    }
}

/// How an attempt ended.
#[derive(Debug, Default, Clone)]
pub struct Completed {
    pub outcome: &'static str,
    pub reason: Option<&'static str>,
    pub databases: Option<serde_json::Value>,
    pub content_sha256: Option<String>,
    pub snapshot: Option<String>,
    pub generation_after: Option<String>,
    pub rules_before: Option<u64>,
    pub rules_after: Option<u64>,
}

/// Which attempts of a provider: SQL conditions, fixed text only.
const SUCCESS: &str = "outcome IN ('updated', 'unchanged', 'not_activated')";
const NEW_CONTENT: &str = "outcome IN ('updated', 'not_activated')";
const FAILURE: &str = "outcome IN ('failed', 'deferred') OR outcome IS NULL";

impl Db {
    pub fn begin_feed_update(&self, provider: &str, mode: &str, accept_fewer: bool, generation: Option<&str>) -> Result<i64, StateError> {
        let pid = std::process::id();
        // The files of an earlier download that nobody applied are replaced by this attempt.
        self.conn.execute(
            "UPDATE feed_updates SET completed_at = ?2, outcome = 'failed', reason = 'not_applied' \
             WHERE provider = ?1 AND outcome = 'downloaded' AND completed_at IS NULL",
            params![provider, now()],
        )?;
        let proc_start = crate::platform::process_stat(pid).ok().flatten().and_then(|s| i64::try_from(s.start_ticks).ok());
        self.conn.execute(
            "INSERT INTO feed_updates(provider, started_at, started_unix, mode, accept_fewer, generation_before, pid, boot_id, \
             proc_start) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![provider, now(), unix_now(), mode, accept_fewer, generation, pid, boot_id(), proc_start],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The files of attempt `id` are here and wait to be applied, perhaps by another process.
    pub fn feed_update_downloaded(&self, id: i64, databases: &serde_json::Value) -> Result<(), StateError> {
        self.conn.execute(
            "UPDATE feed_updates SET outcome = 'downloaded', databases = ?2 WHERE id = ?1 AND completed_at IS NULL",
            params![id, databases.to_string()],
        )?;
        Ok(())
    }

    /// The attempt whose files wait to be applied.
    pub fn feed_update_waiting(&self, provider: &str) -> Result<Option<FeedUpdate>, StateError> {
        self.last_where(provider, "outcome = 'downloaded' AND completed_at IS NULL")
    }

    /// The last run that asked the provider over the network, or may have, and when it began.
    pub fn last_request(&self, provider: &str) -> Result<Option<(i64, Option<serde_json::Value>)>, StateError> {
        let sql = "SELECT started_unix, databases FROM feed_updates WHERE provider = ?1 AND mode = 'native-https' \
                   AND (databases IS NOT NULL OR completed_at IS NULL) ORDER BY id DESC LIMIT 1";
        let row = |r: &Row<'_>| Ok((r.get(0)?, r.get::<_, Option<String>>(1)?.and_then(|s| serde_json::from_str(&s).ok())));
        Ok(self.conn.query_row(sql, params![provider], row).optional()?)
    }

    /// Record the end of attempt `id` and remove old attempts of the same provider.
    pub fn complete_feed_update(&mut self, id: i64, c: &Completed) -> Result<(), StateError> {
        let n = |v: Option<u64>| v.and_then(|v| i64::try_from(v).ok());
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE feed_updates SET completed_at = ?2, outcome = ?3, reason = ?4, databases = ?5, content_sha256 = ?6, snapshot = ?7, \
             generation_after = ?8, rules_before = ?9, rules_after = ?10 WHERE id = ?1 AND completed_at IS NULL",
            params![
                id,
                now(),
                c.outcome,
                c.reason,
                c.databases.as_ref().map(|v| v.to_string()),
                c.content_sha256,
                c.snapshot,
                c.generation_after,
                n(c.rules_before),
                n(c.rules_after)
            ],
        )?;
        let last = |which: &str| format!("SELECT MAX(id) FROM feed_updates WHERE provider = p.provider AND ({which})");
        tx.execute(
            &format!(
                "DELETE FROM feed_updates WHERE id IN (SELECT p.id FROM feed_updates p WHERE p.provider = \
                 (SELECT provider FROM feed_updates WHERE id = ?1) AND p.id NOT IN (SELECT id FROM feed_updates WHERE \
                 provider = p.provider ORDER BY id DESC LIMIT ?2) AND p.id IS NOT ({}) AND p.id IS NOT ({}) AND p.id IS NOT ({}))",
                last(SUCCESS),
                last(NEW_CONTENT),
                last(FAILURE)
            ),
            params![id, KEEP],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn last_where(&self, provider: &str, which: &str) -> Result<Option<FeedUpdate>, StateError> {
        let sql = format!("SELECT * FROM feed_updates WHERE provider = ?1 AND ({which}) ORDER BY id DESC LIMIT 1");
        Ok(self.conn.query_row(&sql, params![provider], FeedUpdate::from_row).optional()?)
    }

    /// All recorded attempts of a provider, the newest first.
    pub fn feed_updates(&self, provider: &str) -> Result<Vec<FeedUpdate>, StateError> {
        let mut q = self.conn.prepare("SELECT * FROM feed_updates WHERE provider = ?1 ORDER BY id DESC")?;
        let rows = q.query_map(params![provider], FeedUpdate::from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn feed_update_history(&self, provider: &str) -> Result<UpdateHistory, StateError> {
        Ok(UpdateHistory {
            last_attempt: self.last_where(provider, "1")?,
            last_success: self.last_where(provider, SUCCESS)?,
            last_new_content: self.last_where(provider, NEW_CONTENT)?,
            last_failure: self.last_where(provider, FAILURE)?.filter(|u| u.outcome != "running"),
        })
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct UpdateHistory {
    pub last_attempt: Option<FeedUpdate>,
    pub last_success: Option<FeedUpdate>,
    pub last_new_content: Option<FeedUpdate>,
    /// The newest attempt that failed, was deferred or was killed.
    pub last_failure: Option<FeedUpdate>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(db: &mut Db, provider: &str, outcome: &'static str) -> i64 {
        let id = db.begin_feed_update(provider, "local-import", false, None).unwrap();
        db.complete_feed_update(id, &Completed { outcome, ..Completed::default() }).unwrap();
        id
    }

    #[test]
    fn old_attempts_go_but_the_last_of_each_kind_stays() {
        let d = crate::private_dir::PrivateDir::new("feed-updates");
        let mut db = Db::open(&d.join("state.sqlite")).unwrap();
        let updated = done(&mut db, "a", "updated");
        let failed = done(&mut db, "a", "failed");
        let other = done(&mut db, "b", "updated");
        let gone = done(&mut db, "a", "unchanged");
        for _ in 0..KEEP {
            done(&mut db, "a", "unchanged");
        }
        let h = db.feed_update_history("a").unwrap();
        assert_eq!((h.last_new_content.unwrap().id, h.last_failure.unwrap().id), (updated, failed));
        assert_eq!(h.last_success.unwrap().id, h.last_attempt.unwrap().id);
        assert_eq!(db.feed_update_history("b").unwrap().last_success.unwrap().id, other);
        let count = |sql: &str| db.conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count("SELECT COUNT(*) FROM feed_updates WHERE provider = 'a'"), KEEP + 2);
        assert_eq!(count(&format!("SELECT COUNT(*) FROM feed_updates WHERE id = {gone}")), 0);
    }

    #[test]
    fn an_attempt_without_an_end_is_running_or_killed_and_never_a_success() {
        let d = crate::private_dir::PrivateDir::new("feed-updates-open");
        let db = Db::open(&d.join("state.sqlite")).unwrap();
        db.begin_feed_update("a", "local-import", false, Some("000001")).unwrap();
        let h = db.feed_update_history("a").unwrap();
        assert_eq!((h.last_attempt.unwrap().outcome.as_str(), h.last_success, h.last_failure), ("running", None, None));
        db.conn.execute("UPDATE feed_updates SET proc_start = proc_start - 1", []).unwrap();
        assert_eq!(db.feed_update_history("a").unwrap().last_failure.unwrap().outcome, "killed");
    }
}
