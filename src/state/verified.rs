// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Record of the last full check of the active rules and the scan history
// Implements: ADR-021
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — record of the last full check
// =============================================================================
//! A full check is work, so it is not done with every `status` or `report health`. What the last one found is written down here, on
//! request only (`report health --full-verify --record`): a command that looks at a server does not change it otherwise. The record
//! is history. It says nothing about other rules than those that it names, and nothing about today.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Db, DbFile, StateError, inspect};

const KEY: &str = "last_full_verification";
/// What `status` shows if nothing was recorded.
pub const NOT_PERFORMED: &str = "NOT_PERFORMED";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verified {
    /// The generation that was active, and whose files were read.
    pub generation: Option<String>,
    pub started_at: String,
    pub completed_at: String,
    /// The checks that failed, by name. Empty: all is in order.
    pub failed: Vec<String>,
    pub engine_version: String,
}

/// Write it down. A database that does not exist is not created for this.
pub fn record(path: &Path, v: &Verified) -> Result<(), StateError> {
    if !matches!(inspect(path)?, DbFile::Present) {
        return Err(StateError::prerequisite("there is no state database yet".into()));
    }
    Db::open(path)?.set_meta_text(KEY, &json!(v).to_string())
}

/// The last one, as `status` and `report health` show it. `current`: the active generation. `now`: seconds since 1970.
pub fn last(db: &Db, current: Option<&str>, now: i64) -> Option<Value> {
    let v: Verified = serde_json::from_str(&db.meta_text(KEY).ok()??).ok()?;
    let at = crate::metrics::parse_rfc3339(&v.completed_at)?;
    Some(json!({
        "generation": v.generation, "started_at": v.started_at, "completed_at": v.completed_at,
        "result": if v.failed.is_empty() { "ok" } else { "failed" }, "failed": v.failed, "engine_version": v.engine_version,
        // Null: the clock was set back.
        "age_days": (at <= now).then(|| (now - at) / 86_400),
        "of_active_generation": v.generation.is_some() && v.generation.as_deref() == current,
        "ran_this_invocation": false,
    }))
}

/// One line. `v`: from [`last`].
pub fn text(v: &Value) -> String {
    let s = |k: &str| v[k].as_str().unwrap_or("?");
    let age = v["age_days"].as_i64().map_or(String::new(), |n| format!(" ({n} days ago)"));
    let failed: Vec<&str> = v["failed"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let result = if failed.is_empty() { "in order".to_string() } else { format!("NOT in order: {}", failed.join(", ")) };
    let other = if v["of_active_generation"] == true { "" } else { ". Other rules are active now: nothing is known about them" };
    format!("last on {}{age}, generation {}: {result}{other}", s("completed_at"), s("generation"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    #[test]
    fn a_record_is_history_and_never_proof_for_other_rules() {
        let d = PrivateDir::new("verified");
        let path = d.join("state.sqlite");
        let mut v = Verified {
            generation: Some("000007".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: "2026-12-20T10:01:00Z".into(),
            failed: vec![],
            engine_version: "0.3.0".into(),
        };
        assert!(record(&path, &v).is_err() && !path.exists());
        let db = Db::open(&path).unwrap();
        let day = crate::metrics::parse_rfc3339("2026-12-23T10:01:00Z").unwrap();
        assert_eq!(last(&db, Some("000007"), day), None);
        record(&path, &v).unwrap();
        let l = last(&db, Some("000007"), day).unwrap();
        assert_eq!((&l["result"], &l["age_days"], &l["of_active_generation"]), (&json!("ok"), &json!(3), &json!(true)));
        assert!(text(&l).contains("3 days ago") && text(&l).ends_with("in order"), "{}", text(&l));
        let l = last(&db, Some("000008"), day).unwrap();
        assert!(l["of_active_generation"] == false && text(&l).contains("nothing is known"), "{}", text(&l));
        assert_eq!(last(&db, None, 0).unwrap()["age_days"], Value::Null, "the clock was set back");
        v.failed = vec!["state_database".into()];
        record(&path, &v).unwrap();
        let l = last(&db, Some("000007"), day).unwrap();
        assert!(l["result"] == "failed" && text(&l).contains("NOT in order: state_database"), "{}", text(&l));
    }
}
