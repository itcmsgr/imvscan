// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Record of rule updates that could not use their new files, until one has
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — record of waiting rule updates
// =============================================================================
//! A compile of rules waits for a running scan only for some minutes, and a scan that is slowed can take many hours. The new files stay
//! where they are and the next update uses them. So that this is not the case for days without a word, the attempts in a row are
//! counted here, for each provider and for the rules of iMVScan. One attempt that works ends the count.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::postponed::time;
use super::{Db, DbFile, StateError, inspect};
use crate::platform::paths::Paths;

const KEY: &str = "rule_updates_waiting";
/// The rules of iMVScan itself, among the ids of the providers.
pub const RULE_SET: &str = "imvscan";
/// From so many attempts in a row it is a warning.
pub const WARN_FROM: u64 = 2;

/// Attempts in a row that did not use the new files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiting {
    pub times: u64,
    pub first_unix: i64,
    pub last_unix: i64,
    /// Of the last attempt, in words.
    pub why: String,
}

impl Waiting {
    /// For programs, and as a sentence. `files`: what is known to wait, such as "Downloaded files".
    pub fn shown(&self, provider: &str, files: &str) -> Value {
        let text = match self.times {
            1 => format!("{files} of {provider} wait since {}: {}", time(self.first_unix), self.why),
            n => format!(
                "{files} of {provider} wait since {}: {n} updates in a row could not use them, the last at {}: {}",
                time(self.first_unix),
                time(self.last_unix),
                self.why
            ),
        };
        let text = format!("{text}. The rules in use are kept, and the next update tries again");
        json!({ "provider": provider, "times": self.times, "first": time(self.first_unix), "last": time(self.last_unix),
            "reason": self.why, "text": text })
    }
}

fn read(c: &rusqlite::Connection) -> Result<BTreeMap<String, Waiting>, StateError> {
    let v: Option<String> = c.query_row("SELECT value FROM meta WHERE key = ?1", [KEY], |r| r.get(0)).optional()?;
    // What cannot be read is not repeated.
    Ok(v.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
}

/// All that wait, by the id of the provider.
pub fn all(db: &Db) -> Result<BTreeMap<String, Waiting>, StateError> {
    read(&db.conn)
}

/// The rules of iMVScan. Every compile takes the newest set, so an activation since the last attempt has ended the wait.
pub fn rule_set(paths: &Paths, db: &Db) -> Result<Option<Waiting>, StateError> {
    let active = crate::generation::activated_at(paths).and_then(|t| crate::metrics::parse_rfc3339(&t));
    Ok(all(db)?.remove(RULE_SET).filter(|w| active.is_none_or(|t| t < w.last_unix)))
}

/// An update of `id` could not use its files, or (`None`) it could. A database that does not exist is not created for this.
pub fn note(path: &Path, id: &str, why: Option<&str>, now: i64) -> Result<(), StateError> {
    if !matches!(inspect(path)?, DbFile::Present) {
        return Ok(());
    }
    let mut db = Db::open(path)?;
    if why.is_none() && !all(&db)?.contains_key(id) {
        return Ok(());
    }
    let tx = db.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut m = read(&tx)?;
    match why {
        None => {
            m.remove(id);
        }
        Some(why) => {
            let w = m.entry(id.into()).or_insert(Waiting { times: 0, first_unix: now, last_unix: now, why: String::new() });
            w.times = w.times.saturating_add(1);
            (w.last_unix, w.why) = (now, why.into());
        }
    }
    tx.execute(
        "INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![KEY, json!(m).to_string()],
    )?;
    Ok(tx.commit()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    #[test]
    fn attempts_in_a_row_are_counted_until_one_works() {
        let d = PrivateDir::new("rules-wait");
        let path = d.join("state.sqlite");
        note(&path, "a", Some("a scan was running"), 1_800_000_000).unwrap();
        assert!(!path.exists());
        let db = Db::open(&path).unwrap();
        note(&path, "a", Some("a scan was running"), 1_800_000_000).unwrap();
        note(&path, "b", Some("x"), 1_800_000_000).unwrap();
        note(&path, "a", Some("the server was too busy"), 1_800_086_400).unwrap();
        let w = all(&db).unwrap().remove("a").unwrap();
        assert_eq!((w.times, w.first_unix, w.last_unix, w.why.as_str()), (2, 1_800_000_000, 1_800_086_400, "the server was too busy"));
        let text = w.shown("a", "Downloaded files")["text"].to_string();
        assert!(text.contains("2 updates in a row") && text.contains("too busy") && text.contains(&time(1_800_000_000)), "{text}");
        note(&path, "a", None, 1_800_100_000).unwrap();
        note(&path, "c", None, 1_800_100_000).unwrap();
        assert_eq!(all(&db).unwrap().into_keys().collect::<Vec<_>>(), ["b"]);
        note(&path, "a", Some("x"), 1_800_200_000).unwrap();
        assert_eq!(all(&db).unwrap()["a"].times, 1);
    }
}
