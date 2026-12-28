// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: State of downloads and files of each provider, as value and as text
// Implements: ADR-034, ADR-037
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — status view
// =============================================================================
//! `imvscan feeds status`: what arrived from each provider, what is in use, and what to do after a failure.
//! The text is made from the value, so the two cannot disagree. No key and no address with a key is known here.
//!
//! * A file that is not selected is a choice, and one that iMVScan cannot use says so. Neither is a failure.
//! * "Active" is read from the active generation, not concluded from a successful download. A file that iMVScan cannot
//!   use is never active, also when it was imported and compiled with the others.
//! * The date of the files, their import and the last run of `imvscan-update` are three things. None stands for another.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Value, json};

use super::download::{self, FileResult};
use super::{BUNDLED, FeedError, ProviderStatus, Registry, data_date, databases, effective_snapshot, executable, first_import, ways};
use crate::generation::{self, GenManifest, update};
use crate::model::FindingClass;
use crate::platform::paths::{Mode, Paths};
use crate::platform::{open_path_nofollow, rfc3339_utc};
use crate::reporting::command;
use crate::reporting::escape::field;
use crate::signatures::Format;
use crate::state::updates::FeedUpdate;
use crate::state::{self, Db, DbFile, StateError, rules_wait};

/// Age of the data, or days without a successful update, after which the user is told. Chosen, not measured.
pub const UPDATE_WARNING_DAYS: i64 = 7;

const NEVER: &str = "NEVER";
const OFF: &str = "OFF";
const FAILED: &str = "FAILED";
/// It did not use the files because something was in the way: another job, little space, a server that is too busy.
const POSTPONED: &str = "POSTPONED";

/// Everything the views need, read once.
pub struct Sources {
    db: Option<Db>,
    active: Option<GenManifest>,
    unix: i64,
}

impl Sources {
    pub fn read(paths: &Paths, unix: i64) -> Result<Self, FeedError> {
        let e = |e: StateError| FeedError(e.to_string());
        let db = match state::inspect(&paths.db_file()).map_err(e)? {
            DbFile::Absent => None,
            _ => Some(Db::open_read(&paths.db_file()).map_err(e)?),
        };
        let id = generation::current(paths).map_err(|e| FeedError(e.to_string()))?;
        let active = id.map(|id| generation::read_manifest(paths, &id)).transpose().map_err(|e| FeedError(e.to_string()))?;
        Ok(Sources { db, active, unix })
    }
}

/// One word for the last attempt.
fn word(outcome: &str) -> &'static str {
    match outcome {
        "updated" | "unchanged" | "not_activated" => "OK",
        "downloaded" => "WAITING",
        "running" => "RUNNING",
        "deferred" => POSTPONED,
        _ => FAILED,
    }
}

/// Text and advice for an attempt that failed or was postponed.
fn explain(u: &FeedUpdate, id: &str) -> (String, String) {
    let files: Vec<FileResult> = u.databases.clone().and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
    if let Some(f) = files.iter().find(|f| !f.arrived() && f.result != "not_tried") {
        let (text, action) = download::explain(&f.result, f.http);
        return (format!("{}: {text}", f.file), action.unwrap_or("Try again later").to_string());
    }
    let again = command("imvscan-update update", id, "PROVIDER");
    let (text, action) = match u.reason.as_deref() {
        _ if u.outcome == "killed" => ("The update was stopped before its end", again),
        Some("disk") => ("There is not enough free disk space for the new files", format!("Free some space, then: {again}")),
        _ if u.outcome == "deferred" => ("The update was postponed", again),
        Some("no_active_rules") => ("The new files have no usable rule; they were not used", "Ask the provider".to_string()),
        Some("fewer_rules") => {
            ("More than half of the rules are gone; the new files were not used", format!("If this is right: {again} --accept-fewer"))
        }
        Some("database_lost") => (
            "A selected file has no usable rule any more; the new files were not used",
            "Leave the file out or ask the provider".to_string(),
        ),
        Some("not_readable" | "no_import_dir" | "no_signature_files" | "unsafe_permissions") => {
            ("The local directory cannot be used", command("imvscan-update test", id, "PROVIDER"))
        }
        Some("not_eligible") => ("The settings do not permit the use of this provider", command("imvscan-update test", id, "PROVIDER")),
        Some("memory_budget") => {
            ("The rules need more memory than permitted", "Select fewer files, or raise limits.memory_budget_mib".to_string())
        }
        Some("not_applied") => ("Downloaded files were not put into use", again),
        Some("refused_before") => ("The same files were refused before", "Wait for new files of the provider".to_string()),
        Some("declined") => ("The files were not wanted in the setup and were removed", again),
        Some("not_stored") => ("The files cannot be stored", "Check the free space".to_string()),
        Some(_) => ("The new files were not used", again),
        None => ("The end of the update is not known", again),
    };
    (text.to_string(), action)
}

/// Whether the daily update runs. None: this installation has no timer, as the portable archive. The link that switches the
/// timer on is looked at; no program is asked.
pub fn daily_update(paths: &Paths) -> Option<bool> {
    timer(paths, "imvscan-update")
}

/// Since when a timer of the package is on and had its chance: not before this start of the system. None: it is off, or not known.
pub fn timer_since(paths: &Paths, name: &str) -> Option<i64> {
    let on = (paths.mode != Mode::Portable).then(|| on_since(Path::new("/"), name))??;
    Some(on.max(system_start(state::jobs::unix_now())))
}

/// A server that was off for days had no timer in this time.
fn system_start(now: i64) -> i64 {
    now - rustix::time::clock_gettime(rustix::time::ClockId::Boottime).tv_sec
}

/// The change time of the link: unlike the time of a file, a copy or a restored backup does not make it older than it is.
fn on_since(root: &Path, name: &str) -> Option<i64> {
    changed(&root.join(format!("etc/systemd/system/timers.target.wants/{name}.timer")))
}

/// The change time of a file or of a link itself, from its open descriptor.
fn changed(path: &Path) -> Option<i64> {
    open_path_nofollow(path).ok().map(|(_, st)| st.st_ctime)
}

/// The timer runs once a day, up to six hours late. After two days without a record it does not work.
const NO_UPDATE_AFTER: i64 = 2 * 86_400;

/// Providers that the daily update is responsible for.
pub fn updated_daily(paths: &Paths, reg: &Registry, today: &str) -> Vec<ProviderStatus> {
    let ready = |st: &ProviderStatus| {
        st.enabled && st.acquisition_method != BUNDLED && (st.import_dir.is_some() || super::download::permitted(st).is_ok())
    };
    reg.status(paths, today).into_iter().filter(ready).collect()
}

/// Those of them without any recorded update, although the timer is on and they are set up for long enough. `on`: since when it is on.
pub fn never_updated(paths: &Paths, providers: &[&str], db: &Db, on: i64, unix: i64) -> Result<Vec<String>, StateError> {
    let mut out = Vec::new();
    for id in providers {
        let set_up = changed(&paths.etc_feeds.join(format!("{id}.toml"))).unwrap_or(unix);
        if unix - on.max(set_up) > NO_UPDATE_AFTER && db.feed_update_history(id)?.last_attempt.is_none() {
            out.push(id.to_string());
        }
    }
    Ok(out)
}

/// Whether a timer of the package is on. None: the installation has none.
pub fn timer(paths: &Paths, name: &str) -> Option<bool> {
    (paths.mode != Mode::Portable).then(|| timer_on(Path::new("/"), name))?
}

fn timer_on(root: &Path, name: &str) -> Option<bool> {
    let there = |p: &str| open_path_nofollow(&root.join(p)).is_ok();
    let unit = ["usr/lib/systemd/system", "lib/systemd/system", "etc/systemd/system"];
    unit.iter().any(|d| there(&format!("{d}/{name}.timer"))).then(|| there(&format!("etc/systemd/system/timers.target.wants/{name}.timer")))
}

/// What is known of the key: a word, and more about it. Nothing here says that a key or a subscription is valid.
fn key(paths: &Paths, st: &ProviderStatus, db: Option<&Db>) -> Result<Value, StateError> {
    let is = |state: &str, detail: Option<String>| Ok(json!({ "state": state, "detail": detail }));
    let Some(name) = st.credential_ref.as_ref().filter(|_| way(st) == ways::NATIVE_HTTPS) else { return is("not_needed", None) };
    match st.credential.as_str() {
        "present" => {}
        "missing" => return is("none", None),
        other if other.starts_with("not known") => return is("not_known", None),
        other => return is("not_usable", Some(other.to_string())),
    }
    let stored = open_path_nofollow(&paths.secrets.join(name)).map(|(_, m)| m.st_mtime).ok();
    let Some((began, files)) = db.map(|db| db.last_request(&st.id)).transpose()?.flatten() else { return is("not_used", None) };
    if stored.is_some_and(|s| s > began) {
        return is("not_used", None);
    }
    let files: Vec<FileResult> = files.and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
    if files.iter().any(FileResult::arrived) {
        return is("files_came", Some(download::date_text(began)));
    }
    let answer = files.iter().find(|f| f.result != "not_tried").map(|f| download::explain(&f.result, f.http).0);
    is("no_files", answer)
}

/// State of one provider at one time.
pub fn provider(paths: &Paths, st: &ProviderStatus, src: &Sources) -> Result<Value, FeedError> {
    let e = |e: StateError| FeedError(e.to_string());
    let attempts = src.db.as_ref().map(|db| db.feed_updates(&st.id)).transpose().map_err(e)?.unwrap_or_default();
    let history = src.db.as_ref().map(|db| db.feed_update_history(&st.id)).transpose().map_err(e)?.unwrap_or_default();
    let last = history.last_attempt.as_ref();
    let download = if !st.enabled { OFF } else { last.map_or(NEVER, |u| word(&u.outcome)) };
    let error = last.filter(|_| [FAILED, POSTPONED].contains(&download)).map(|u| {
        let (text, action) = explain(u, &st.id);
        json!({ "code": u.reason, "at": u.completed_at.as_ref().unwrap_or(&u.started_at), "text": text, "action": action })
    });
    let from_provider = |m: &&GenManifest| m.snapshot_of(&st.id).is_some();
    let active = src.active.as_ref().filter(from_provider);
    // The next scan leaves the rules out if they may not be used now, also when they are in the active generation.
    let in_use = active.filter(|_| st.eligible);
    let imported = match active {
        // The included rules can come from another set than that of the program package.
        Some(m) if st.acquisition_method == BUNDLED => generation::included::compiled(&paths.signatures, m, &st.id),
        _ => effective_snapshot(paths, st)?,
    };

    let dates = download::ServerDates::read(paths, &st.id);
    let counts = active.map(|m| generation::rules_by_file(m, st)).unwrap_or_default();

    // The files: those of the definition, chosen ones, and others that came.
    let mut names: Vec<(String, &str)> =
        st.selection.files().map(|(f, d)| (f.to_string(), if d.is_some() { "definition" } else { "setting" })).collect();
    for f in imported.iter().flat_map(|(_, m)| &m.files) {
        if names.iter().all(|(n, _)| *n != f.name) {
            names.push((f.name.clone(), "download"));
        }
    }
    let result = |u: &FeedUpdate, file: &str| -> Option<FileResult> {
        let v: Vec<FileResult> = serde_json::from_value(u.databases.clone()?).ok()?;
        v.into_iter().find(|r| r.file == file)
    };
    let files: Vec<Value> = names
        .iter()
        .map(|(file, known_from)| {
            let newest = imported.as_ref().and_then(|(_, m)| m.files.iter().find(|f| f.name == *file));
            let here = newest.is_some();
            let used = active.and_then(|m| m.sources.iter().find(|s| s.provider == st.id && s.path.rsplit('/').next() == Some(file)));
            // A directory comes as a whole; a download has a result for each file.
            let came = |u: &&FeedUpdate| match result(u, file) {
                Some(r) => r.arrived(),
                None => u.databases.is_none() && here && word(&u.outcome) == "OK",
            };
            let error = last.and_then(|u| result(u, file)).filter(|r| !r.arrived()).map(|r| {
                let (text, action) = download::explain(&r.result, r.http);
                json!({ "code": r.result, "http": r.http, "text": text, "action": action })
            });
            // Rules in use have the class that they were compiled with, as in a scan.
            let supported = Format::detect(std::path::Path::new(file)).is_some_and(|f| executable(f.name()));
            let sha256 = used.map(|s| &s.sha256).or(newest.map(|f| &f.sha256));
            let class = databases::class(st.selection.get(file).map(|d| d.category.as_str()));
            let class = class.map(|c| used.zip(active).map_or(c, |(s, m)| m.class_of(s).0).name());
            json!({
                "file": file, "known_from": known_from, "about": st.selection.get(file).map(|d| &d.about),
                "category": st.selection.get(file).map(|d| &d.category), "class": class,
                "supported": supported,
                "selected": st.selection.uses(file), "last_update": attempts.iter().find(came).and_then(|u| u.completed_at.as_ref()),
                "data_date": sha256.and_then(|h| dates.of(file, h)).map(download::date_text),
                "imported": here, "active": supported && in_use.is_some() && used.is_some(), "error": error,
                "rules_active": used.filter(|_| supported && in_use.is_some()).and_then(|_| counts.get(file)).map(|n| n.0), "size": used.map(|s| s.size).or(newest.map(|f| f.size)),
            })
        })
        .collect();

    let day = |t: &str| crate::metrics::parse_rfc3339(t);
    let success = history.last_success.as_ref().and_then(|u| u.completed_at.clone());
    let age = |t: Option<&str>| t.and_then(day).filter(|t| *t <= src.unix).map(|t| (src.unix - t) / 86_400);
    let age_days = age(success.as_deref());
    // The files in use, else the newest that are here.
    let (snapshot, dated) = match (active, &imported) {
        (Some(m), _) => (m.snapshot_of(&st.id), m.data_date(paths, &st.id)),
        (None, Some((_, m))) => {
            (Some(m.id.as_str()), data_date(paths, &st.id, &m.id, m.files.iter().map(|f| (f.name.as_str(), f.sha256.as_str()))))
        }
        (None, None) => (None, None),
    };
    let data_age_days = age(dated.as_deref());
    // Only where an update is set up: files that were imported by hand once have no such date. The date of the data
    // counts if it is known: an update that finds nothing new makes nothing younger.
    let overdue = st.enabled && last.is_some() && data_age_days.or(age_days).is_none_or(|d| d >= UPDATE_WARNING_DAYS);
    let next = update::next_download(paths, st).map_err(e)?.filter(|t| *t > src.unix);
    let by = active.map(|m| &m.coverage["by_provider"][&st.id]);
    let count = |k: &str| by.and_then(|g| g[k].as_u64());
    let scan = src.db.as_ref().map(Db::last_finished_scan).transpose().map_err(e)?.flatten();
    let scanned_with = scan.as_ref().and_then(|s| s.generation.as_deref());
    let in_generation = match (scanned_with, active) {
        (Some(g), Some(m)) if g == m.id => Some(true),
        // Another generation: its own list decides, if it still exists.
        (Some(g), _) => generation::read_manifest(paths, g).ok().map(|m| m.snapshot_of(&st.id).is_some()),
        (None, _) => None,
    };
    // A scan leaves out rules that may not be used at that time, for example after the end of a licence.
    let used_these_rules = match in_generation {
        Some(true) => scan.as_ref().and_then(|s| state::early::left_out(s, &st.id)).map(|left_out| !left_out),
        other => other,
    };
    // Files that were declined or replaced do not wait any more.
    let waiting = match &src.db {
        Some(db) if st.enabled => {
            let downloaded = way(st) == ways::NATIVE_HTTPS;
            let w = rules_wait::all(db).map_err(e)?.remove(&st.id);
            let here = w.is_some() && (!downloaded || db.feed_update_waiting(&st.id).map_err(e)?.is_some());
            w.filter(|_| here).map(|w| w.shown(&st.id, if downloaded { "Downloaded files" } else { "The files" }))
        }
        _ => None,
    };
    Ok(json!({
        "waiting": waiting,
        "id": st.id, "name": st.name, "enabled": st.enabled, "state": st.state, "blocked_by": st.blocked_by,
        "way": way(st), "download": download, "last_attempt": last.map(|u| &u.started_at), "last_success": success,
        "last_new_files": history.last_new_content.as_ref().and_then(|u| u.completed_at.as_ref()),
        "error": error, "days_since_success": age_days, "overdue": overdue,
        "next_request_from": next.and_then(|t| u64::try_from(t).ok()).map(|t| rfc3339_utc(UNIX_EPOCH + Duration::from_secs(t))),
        "generation": in_use.map(|m| &m.id),
        "data_date": dated, "data_age_days": data_age_days,
        // Importing the same files again does not make them newer.
        "imported_at": snapshot.and_then(|id| first_import(paths, &st.id, id)),
        "rules": in_use.map(|_| json!({
            "received": count("rules_received"), "active": count("rules_active"), "suppressed": count("rules_suppressed"),
            "unsupported": count("rules_unsupported"), "invalid": count("rules_invalid"),
        })),
        "key": key(paths, st, src.db.as_ref()).map_err(e)?,
        "daily_update": daily_update(paths),
        "memory_all_rules": active.map(|m| m.load_peak_rss_bytes),
        "last_scan": scan.as_ref().map(|s| json!({
            "id": s.id, "completed_at": s.completed_at, "generation": s.generation,
            "used_these_rules": used_these_rules,
        })),
        "databases": files,
    }))
}

/// How the files come with the present settings.
fn way(st: &ProviderStatus) -> &'static str {
    if st.acquisition_method == BUNDLED {
        BUNDLED
    } else if st.import_dir.is_some() {
        if ways::allowed(&st.ways, ways::VENDOR_MANAGED).is_ok() { ways::VENDOR_MANAGED } else { ways::LOCAL_IMPORT }
    } else if ways::allowed(&st.ways, ways::NATIVE_HTTPS).is_ok() {
        ways::NATIVE_HTTPS
    } else {
        ways::LOCAL_IMPORT
    }
}

/// Rule updates that could not use their new files, those of iMVScan itself among them. What cannot be read has a check of its own.
pub fn waiting(paths: &Paths, reg: &Registry, today: &str, unix: i64) -> Vec<Value> {
    let v = status(paths, reg, None, today, unix).unwrap_or_default();
    let mut out: Vec<Value> =
        v["providers"].as_array().into_iter().flatten().map(|p| p["waiting"].clone()).filter(|w| !w.is_null()).collect();
    let own = Db::open_read(&paths.db_file()).ok().and_then(|db| rules_wait::rule_set(paths, &db).ok().flatten());
    out.extend(own.map(|w| w.shown(rules_wait::RULE_SET, "The new rules")));
    out
}

/// All providers whose files are not part of the package, or the one that is named.
pub fn status(paths: &Paths, reg: &Registry, only: Option<&str>, today: &str, unix: i64) -> Result<Value, FeedError> {
    let src = Sources::read(paths, unix)?;
    let mut out = Vec::new();
    let (mut found, mut included) = (false, 0);
    for st in reg.status(paths, today) {
        if only.is_some_and(|id| id != st.id) {
            continue;
        }
        found = true;
        if st.acquisition_method == BUNDLED {
            included += u64::from(st.enabled);
            if only.is_none() {
                continue;
            }
        }
        out.push(provider(paths, &st, &src)?);
    }
    if let (Some(id), false) = (only, found) {
        return Err(FeedError(reg.unknown(paths, id)));
    }
    Ok(json!({ "providers": out, "included_providers": included }))
}

/// "2026-12-24 08:15 UTC"
fn clock(v: &Value) -> String {
    let t = v.as_str().unwrap_or_default();
    match (t.get(..10), t.get(11..16)) {
        (Some(d), Some(h)) => format!("{d} {h} UTC"),
        _ => "never".into(),
    }
}

/// "2026-12-24", or `none` without a date.
fn day_or(v: &Value, none: &'static str) -> String {
    v.as_str().and_then(|t| t.get(..10)).unwrap_or(none).to_string()
}

/// The state of the updates. Without a run, files that are here came by hand.
fn update_word(p: &Value) -> &str {
    if p["download"] == NEVER && !p["imported_at"].is_null() { "BY HAND" } else { s(p, "download") }
}

fn run_clock(v: &Value) -> String {
    if v.is_null() { "none".into() } else { clock(v) }
}

/// The updates work, and the files are old all the same.
pub fn only_data_is_old(p: &Value) -> bool {
    p["overdue"] == true && p["days_since_success"].as_i64().is_some_and(|d| d < UPDATE_WARNING_DAYS)
}

fn files(p: &Value) -> impl Iterator<Item = &Value> {
    p["databases"].as_array().into_iter().flatten()
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("unknown")
}

fn size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{} KiB", bytes / 1024),
        _ => format!("{} MiB", bytes / 1_048_576),
    }
}

/// What needs attention, for the list and the detail view.
fn remarks(p: &Value, out: &mut String) {
    if let Some(t) = p["waiting"]["text"].as_str() {
        let _ = writeln!(out, "  {}", field(t));
    }
    let e = &p["error"];
    if !e.is_null() {
        let _ = writeln!(out, "  {}", field(s(e, "text")));
        let kept = if p["generation"].is_null() { "" } else { " The rules in use are kept." };
        let _ = writeln!(out, "  Last successful update: {}.{kept}", clock(&p["last_success"]));
        let _ = writeln!(out, "  {}", field(s(e, "action")));
    } else if only_data_is_old(p) {
        let (n, see) = (&p["data_age_days"], command("imvscan feeds status", s(p, "id"), "PROVIDER"));
        let _ = writeln!(out, "  The updates work, but the newest file of the provider is {n} days old. Files: {see}");
    } else if p["overdue"] == true {
        let _ = writeln!(
            out,
            "  No successful update for {} days or more. {}",
            UPDATE_WARNING_DAYS,
            command("imvscan-update update", s(p, "id"), "PROVIDER")
        );
    }
    if !p["next_request_from"].is_null() && p["way"] == ways::NATIVE_HTTPS {
        let _ = writeln!(out, "  Next download possible from {}", clock(&p["next_request_from"]));
    }
}

/// One line for each provider, and what to do.
pub fn list_text(v: &Value) -> String {
    let all: Vec<&Value> = v["providers"].as_array().into_iter().flatten().collect();
    let mut out = format!("{:<21} {:<18} {:<5} {:<10} {:<10} Last run\n", "Provider", "Update", "Files", "File date", "Imported");
    for p in &all {
        let selected = files(p).filter(|f| f["selected"] == true && f["supported"] == true).count();
        let active = files(p).filter(|f| f["active"] == true).count();
        // "2/3": two of three selected files are in use.
        let used = if p["enabled"] == true { format!("{active}/{selected}") } else { "-".into() };
        let why: Vec<&str> = p["blocked_by"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let ended = why.iter().find_map(|w| w.split_once("expired on ")?.1.get(..10));
        let update = ended.filter(|_| p["enabled"] == true).map_or(update_word(p).to_string(), |d| format!("EXPIRED {d}"));
        let _ = writeln!(
            out,
            "{:<21} {:<18} {used:<5} {:<10} {:<10} {}",
            field(s(p, "id")),
            field(&update),
            day_or(&p["data_date"], if p["imported_at"].is_null() { "-" } else { "not known" }),
            day_or(&p["imported_at"], "no"),
            day_or(&p["last_success"], "none")
        );
        if p["enabled"] == true && !why.is_empty() {
            let _ = writeln!(out, "  Problem: {}", field(&why.join("; ")));
        }
        remarks(p, &mut out);
    }
    let _ = writeln!(out, "\nProviders whose rules are part of the package: {}", v["included_providers"]);
    out += "Files 2/3: two of three selected files are in use. Dates are in UTC.\n";
    out += "Details: imvscan feeds status PROVIDER\nSet up a provider: imvscan-update setup PROVIDER\n";
    out
}

/// Everything about one provider.
pub fn detail_text(p: &Value) -> String {
    let mut out = String::new();
    let mut line = |k: &str, v: &str| {
        let _ = writeln!(out, "{k:<17} {}", field(v));
    };
    let number = |v: &Value| v.as_u64().map_or("unknown".to_string(), |n| n.to_string());
    line("Provider", s(p, "name"));
    if p["enabled"] == true && p["state"] != "eligible" {
        let why: Vec<&str> = p["blocked_by"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        line("Settings", &if why.is_empty() { s(p, "state").to_string() } else { why.join("; ") });
    }
    line("Update", update_word(p));
    line(
        "Files come from",
        match s(p, "way") {
            ways::NATIVE_HTTPS => "download by iMVScan",
            ways::VENDOR_MANAGED => "a local directory that the provider's own tool fills",
            BUNDLED => "the package",
            _ => "a local directory, imported by the administrator",
        },
    );
    if s(p, "way") != BUNDLED {
        let more = p["key"]["detail"].as_str();
        line(
            "Key",
            &match s(&p["key"], "state") {
                "not_needed" => "not needed".to_string(),
                "none" => "none".to_string(),
                "not_used" => "stored, not used yet".to_string(),
                "files_came" => format!("stored, the provider sent files with it on {}", clock(&p["key"]["detail"])),
                "no_files" => more.map_or("stored, the last request has no result".into(), |t| format!("stored, last request: {t}")),
                "not_usable" => format!("cannot be used: {}", more.unwrap_or("unknown")),
                _ => "not known: this user may not see it".to_string(),
            },
        );
        line(
            "Daily update",
            match p["daily_update"].as_bool() {
                Some(true) => "on",
                Some(false) => "off; to switch it on: sudo systemctl enable --now imvscan-update.timer",
                None => "not part of this installation",
            },
        );
    }
    line(
        "File date",
        &match (&p["data_date"], &p["data_age_days"]) {
            (Value::Null, _) => "not known: the provider's server gave none, and a copied file does not show it".to_string(),
            (d, Value::Null) => day_or(d, "not known"),
            (d, n) => format!("{}, the newest file ({n} days old)", day_or(d, "not known")),
        },
    );
    match &p["imported_at"] {
        Value::Null if s(p, "way") == BUNDLED => line("Imported", "comes with the package"),
        Value::Null => line("Imported", "no files"),
        at => line("Imported", &clock(at)),
    }
    // An import by hand is no update run.
    line("Last update run", &run_clock(&p["last_attempt"]));
    line("Last good update", &run_clock(&p["last_success"]));
    line("Last new files", &run_clock(&p["last_new_files"]));
    match &p["generation"] {
        Value::String(g) => line("In use", &format!("yes, generation {g}")),
        // The line "Settings" has the reasons of a provider that is switched on.
        _ if p["enabled"] == false => {
            let why: Vec<&str> = p["blocked_by"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            line("In use", &if why.is_empty() { "no".to_string() } else { format!("no: {}", why.join("; ")) });
        }
        _ => line("In use", "no"),
    }
    let r = &p["rules"];
    if !r.is_null() {
        line("Active rules", &format!("{} of {} received", number(&r["active"]), number(&r["received"])));
        line(
            "Not active",
            &format!(
                "{} excluded, {} not supported, {} invalid",
                number(&r["suppressed"]),
                number(&r["unsupported"]),
                number(&r["invalid"])
            ),
        );
    }
    if let Some(b) = p["memory_all_rules"].as_u64() {
        line("Memory", &format!("{} to prepare the rules of all providers together", size(b)));
    }
    let scan = &p["last_scan"];
    line(
        "Last scan",
        &match (&scan["used_these_rules"], scan.is_null()) {
            (_, true) => "none yet".to_string(),
            (Value::Bool(true), _) => format!("{} used rules of this provider", clock(&scan["completed_at"])),
            (Value::Bool(false), _) => format!("{} did not use rules of this provider", clock(&scan["completed_at"])),
            _ => format!("{}: not known whether it used rules of this provider", clock(&scan["completed_at"])),
        },
    );
    let mut more = String::new();
    remarks(p, &mut more);
    out += &more;
    let _ = writeln!(
        out,
        "\n{:<44} {:<12} {:<9} {:<7} {:>9} {:>9}  {:<10}  Last update run",
        "Database", "Selected", "Imported", "Active", "Rules", "Size", "File date"
    );
    let yes = |v: &Value| if *v == true { "yes" } else { "no" };
    for f in files(p) {
        let selected = if f["supported"] == true { yes(&f["selected"]) } else { "unsupported" };
        let _ = writeln!(
            out,
            "{:<44} {selected:<12} {:<9} {:<7} {:>9} {:>9}  {:<10}  {}",
            field(s(f, "file")),
            yes(&f["imported"]),
            yes(&f["active"]),
            f["rules_active"].as_u64().map_or("-".into(), |n| n.to_string()),
            f["size"].as_u64().map_or("-".into(), size),
            day_or(&f["data_date"], if f["imported"] == true { "not known" } else { "-" }),
            run_clock(&f["last_update"])
        );
        if let Some(t) = f["error"]["text"].as_str() {
            let _ = writeln!(out, "  {}", field(t));
        }
        if f["known_from"] == "download" {
            out += "  Not named in the definition of the provider; seen in its files\n";
        }
    }
    let of = |f: &Value| FindingClass::of_category(f["class"].as_str());
    if let Some(t) = databases::other_findings_text(files(p).map(|f| (s(f, "file"), of(f)))) {
        let _ = writeln!(out, "\n{}", field(&t));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The link of the timer decides, also a broken one: systemd reads it in the same way.
    #[test]
    fn the_link_says_whether_the_daily_update_is_on() {
        let root = crate::private_dir::PrivateDir::new("timer");
        assert_eq!(timer_on(&root, "imvscan-update"), None);
        let unit = root.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&unit).unwrap();
        std::fs::write(unit.join("imvscan-update.timer"), "").unwrap();
        assert_eq!((timer_on(&root, "imvscan-update"), on_since(&root, "imvscan-update")), (Some(false), None));
        let wants = root.join("etc/systemd/system/timers.target.wants");
        std::fs::create_dir_all(&wants).unwrap();
        std::os::unix::fs::symlink("/usr/lib/systemd/system/imvscan-update.timer", wants.join("imvscan-update.timer")).unwrap();
        assert_eq!(timer_on(&root, "imvscan-update"), Some(true));
        let now = crate::state::jobs::unix_now();
        assert!(on_since(&root, "imvscan-update").is_some_and(|t| (now - 60..=now).contains(&t)), "since the link was made");
        assert!((1..now).contains(&system_start(now)), "a start in the past");
    }

    /// Switched on for more than two days and nothing recorded: said. Switched on or set up only now, or any attempt, also a failed
    /// one: not said here, because the attempt speaks for itself.
    #[test]
    fn a_daily_update_that_never_ran_is_named_but_not_at_once() {
        let root = crate::private_dir::PrivateDir::new("never-updated");
        let paths = Paths::resolve(Some(&root), false).unwrap();
        std::fs::create_dir_all(&paths.etc_feeds).unwrap();
        std::fs::write(paths.etc_feeds.join("a.toml"), "").unwrap();
        let db = Db::open(&root.join("state.sqlite")).unwrap();
        let now = crate::state::jobs::unix_now();
        let later = now + NO_UPDATE_AFTER + 60;
        let names = |on, unix| never_updated(&paths, &["a", "without-file"], &db, on, unix).unwrap();
        assert_eq!(names(now, later), ["a"]);
        assert!(names(later - 60, later).is_empty(), "switched on a minute ago");
        assert!(names(0, now).is_empty(), "set up a minute ago");
        db.begin_feed_update("a", "native-https", false, None).unwrap();
        assert!(names(now, later).is_empty());
    }
}
