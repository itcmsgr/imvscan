// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Readable text of status, signatures status and feeds list, made from the JSON of the same commands
// Implements: ADR-037, ADR-043, ADR-044
//
// meta:type="cli"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — readable status views
// =============================================================================
//! `status`, `signatures status` and `feeds list` for people. Each text is made from the JSON value that the same
//! command prints for programs, so the two cannot disagree. Nothing is claimed that was not looked at: "Not
//! checked" and "Not performed" say so. Credentials appear only as the state that the registry gives.
//!
//! `warnings` and `not_used` come from the provider registry. This module judges no licence and no subscription.

use std::fmt::Write as _;

use serde_json::{Value, json};

use imvscan::feeds::{self, BUNDLED, LOCAL, Registry};
use imvscan::generation;
use imvscan::platform::paths::Paths;
use imvscan::reporting::escape::field;
use imvscan::state::early::Uncovered;

const LABEL: usize = 23;

fn line(s: &mut String, label: &str, value: &str) {
    let _ = writeln!(s, "  {label:<LABEL$}{}", field(value));
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("unknown")
}

/// `2026-12-23 (today)`, `2026-12-20 (3 days ago)`; the date alone if the clock is behind it.
fn dated(at: &str) -> String {
    let day = at.get(..10).unwrap_or(at);
    let from = imvscan::metrics::parse_rfc3339(&format!("{day}T00:00:00Z"));
    match from.map(|t| (imvscan::state::jobs::unix_now() - t).div_euclid(86_400)) {
        Some(0) => format!("{day} (today)"),
        Some(1) => format!("{day} (1 day ago)"),
        Some(n) if n > 1 => format!("{day} ({n} days ago)"),
        _ => day.to_string(),
    }
}

/// The rules of the active generation as counted when it was compiled, per provider. Null without one, or
/// when its manifest cannot be read.
pub fn rules(p: &Paths) -> Value {
    let Some(m) = generation::current(p).ok().flatten().and_then(|id| generation::read_manifest(p, &id).ok()) else {
        return Value::Null;
    };
    // A file of the registry that cannot be used changes nothing about the rules of the other providers.
    let registry = Registry::load_usable(p).0.status(p, &imvscan::state::now()[..10]);
    let keys = ["received", "active", "suppressed", "unsupported", "invalid"];
    let mut sum = [0u64; 5];
    let mut providers = Vec::new();
    for (id, g) in m.coverage["by_provider"].as_object().into_iter().flatten() {
        let n = keys.map(|k| g[format!("rules_{k}")].as_u64().unwrap_or(0));
        for (s, n) in sum.iter_mut().zip(n) {
            *s += n;
        }
        let source = match registry.iter().find(|s| s.id == *id) {
            _ if id == LOCAL => "own",
            Some(s) if s.acquisition_method == BUNDLED => "included",
            Some(_) => "imported",
            None => "unknown",
        };
        let snapshot = m.sources.iter().find(|s| s.provider == *id).and_then(|s| s.snapshot.as_deref());
        // The time of an import is not the age of the data.
        let date = m.data_date(p, id).map(|d| d.chars().take(10).collect::<String>());
        let imported = snapshot.and_then(|s| feeds::first_import(p, id, s));
        let mut x = json!({ "provider": id, "source": source, "data_date": date, "imported_at": imported });
        for (k, n) in keys.iter().zip(n) {
            x[*k] = json!(n);
        }
        providers.push(x);
    }
    let mut v =
        json!({ "generation": m.id, "prepared_at": m.created_at, "compiled_by_this_version": m.by_this_program(), "providers": providers });
    for (k, n) in keys.iter().zip(sum) {
        v[*k] = json!(n);
    }
    v
}

/// Which set of included rules is in use, and what is known about its signature.
fn included_set(s: &mut String, v: &Value) {
    let (v, u) = (&v["included_rules"], &v["included_rules"]["in_use"]);
    if !u.is_null() {
        let (from, signature) = match (text(u, "origin"), text(u, "signature")) {
            ("program", _) => ("part of the program package", String::new()),
            (o, sig) => (
                if o == "package" { "package imvscan-rules" } else { "downloaded by imvscan-update" },
                match sig {
                    "verified" => ", signature verified now".to_string(),
                    "revoked" => format!(", REVOKED: {}", text(u, "detail")),
                    _ => format!(", signature not checked now: {}", text(u, "detail")),
                },
            ),
        };
        line(s, "Included rule set", &format!("{}, {from}{signature}", text(u, "version")));
        line(s, "Included rules from", &dated(text(u, "date")));
        for x in u["sources"].as_array().into_iter().flatten() {
            let what = match text(x, "state") {
                "withdrawn" => format!("{}: not part of the rules any more: {}", text(x, "provider"), text(x, "reason")),
                state => format!(
                    "{}: {} rules, content of {}, revision {}, checked by iMVScan on {}{}",
                    text(x, "provider"),
                    x["rules"],
                    text(x, "data_date"),
                    text(x, "revision").get(..12).unwrap_or("unknown"),
                    text(x, "checked_at"),
                    if state == "check_overdue" { ", too long ago" } else { "" }
                ),
            };
            line(s, "Source", &what);
        }
    }
    let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    for n in list("not_used").iter().filter(|n| n["state"] == "older") {
        line(s, "Note", text(n, "text"));
    }
    for w in list("warnings") {
        line(s, "Warning", w.as_str().unwrap_or("unknown"));
    }
}

fn of_source<'a>(rules: &'a Value, source: &'a str) -> impl Iterator<Item = &'a Value> {
    rules["providers"].as_array().into_iter().flatten().filter(move |p| p["source"] == source)
}

fn names<'a>(l: impl Iterator<Item = &'a Value>) -> Vec<&'a str> {
    l.map(|p| text(p, "provider")).collect()
}

/// What the registry says about rules that are not used, or used with a remark.
fn provider_remarks(s: &mut String, v: &Value) {
    for n in v["not_used"].as_array().into_iter().flatten() {
        let why: Vec<&str> = n["reasons"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        line(s, "NOT USED", &format!("{}: {}", text(n, "provider"), why.join("; ")));
    }
    for w in v["warnings"].as_array().into_iter().flatten() {
        line(s, "Warning", &format!("{}: {}", text(w, "provider"), text(w, "text")));
    }
}

/// `rights_missing`: this user may not read or write something, so what the checks say about it is not known.
/// `early`: what scans that ended early found. `daily_update`: the state of the timer for updates.
pub fn status_text(v: &Value, rights_missing: bool, early: &[Uncovered], postponed: Option<&str>, daily_update: &str) -> String {
    let mut s = String::from("ENGINE\n");
    let i = &v["installation"];
    let state = match text(i, "state") {
        "READY" => "Ready",
        "INITIALIZATION_REQUIRED" => "Initialization required: the first scan prepares the rules",
        "WARNING" => "Works, with warnings: see imvscan doctor",
        _ if rights_missing => "Not known: this user lacks the rights to check it. Run: sudo imvscan status",
        _ => "Failure: see imvscan doctor",
    };
    line(&mut s, "Installation", state);
    line(&mut s, "Build", &imvscan::reporting::version_text());
    line(&mut s, "Mode", text(v, "mode"));
    line(&mut s, "Scan mode", "Read-only, report only");
    line(&mut s, "Network required", "No; only the separate program imvscan-update can use it");
    line(&mut s, "Automatic scans", "None: iMVScan never starts a scan itself (use cron)");
    line(&mut s, "Automatic rule update", daily_update);

    s += "\nDETECTION\n";
    let r = &v["rules"];
    if r.is_null() {
        line(
            &mut s,
            "Active rules",
            match v["active_generation"].is_null() {
                _ if rights_missing => "Not known: this user lacks the rights to read them",
                true => "None yet",
                false => "Not known: the rule generation cannot be read",
            },
        );
    } else {
        let all = names(r["providers"].as_array().into_iter().flatten().filter(|p| p["source"] != "own"));
        line(&mut s, "Rule providers", &format!("{} ({})", all.len(), all.join(", ")));
        let received = |src: &str| of_source(r, src).filter_map(|p| p["received"].as_u64()).sum::<u64>();
        line(&mut s, "Included rules", &received("included").to_string());
        let imported = names(of_source(r, "imported"));
        let byol =
            if imported.is_empty() { "None in use".into() } else { format!("{} from {}", received("imported"), imported.join(", ")) };
        line(&mut s, "Optional providers", &byol);
        if received("own") > 0 {
            line(&mut s, "Your own rules", &received("own").to_string());
        }
        for (label, k) in [
            ("Active rules", "active"),
            ("Suppressed rules", "suppressed"),
            ("Unsupported rules", "unsupported"),
            ("Invalid rules", "invalid"),
        ] {
            line(&mut s, label, &r[k].to_string());
        }
        if r["compiled_by_this_version"] == false {
            line(&mut s, "Note", "counted by another version of iMVScan; the next scan or imvscan signatures compile counts again");
        }
        line(&mut s, "Rule generation", &format!("{}, prepared {}", text(r, "generation"), dated(text(r, "prepared_at"))));
        if v["included_rules"]["in_use"].is_null()
            && let Some(d) = of_source(r, "included").filter_map(|p| p["data_date"].as_str()).max()
        {
            line(&mut s, "Included rules from", &dated(d));
        }
    }
    included_set(&mut s, v);
    if !r.is_null() {
        let signed = if imvscan::ruleset::updates_available() { ", or with imvscan-update rules" } else { "" };
        line(&mut s, "Rule updates", &format!("Included rules: with new packages{signed}"));
    }
    provider_remarks(&mut s, v);

    s += "\nHEALTH\n";
    // `info` stands for a file that is there but was not read in full, or for one that the first scan makes.
    let level = |name: &str, there: &str| match i["checks"][name].as_str() {
        Some("info") if !v[there].is_null() => "Present; the content was not checked",
        Some("ok") => "OK",
        Some("info") => "Not prepared yet",
        Some("warn") => "Warning: see imvscan doctor",
        Some(_) if rights_missing => "Not known without the rights: see imvscan doctor",
        Some(_) => "FAILURE: see imvscan doctor",
        None => "Not checked",
    };
    line(&mut s, "Configuration", level("configuration", ""));
    line(&mut s, "Rule files", level("signature_generation", "active_generation"));
    line(&mut s, "Scan history", level("state_database", "state_database"));
    let not_known = |what: &str| v["not_known"].as_array().into_iter().flatten().any(|x| x["what"] == what);
    const SEE: &str = "Not known: see imvscan doctor";
    let last = || match v["maintenance"]["last_run"].as_str() {
        Some(t) => format!("last run {}", dated(t)),
        None if not_known("last_maintenance") => "last run not known: see imvscan doctor".to_string(),
        None => "no run yet".to_string(),
    };
    match v["maintenance"]["timer"].as_bool() {
        Some(true) if i["checks"]["maintenance"] == "warn" => {
            line(&mut s, "Maintenance", &format!("WARNING: on (imvscan-maintenance.timer), but {}: see imvscan doctor", last()))
        }
        Some(true) => line(&mut s, "Maintenance", &format!("On (imvscan-maintenance.timer), {}", last())),
        Some(false) => line(&mut s, "Maintenance", "Off; imvscan-maintenance.timer, see man imvscan-maintenance-run"),
        None => {}
    }
    for w in v["waiting_updates"].as_array().into_iter().flatten() {
        let warn = w["times"].as_u64() >= Some(imvscan::state::rules_wait::WARN_FROM);
        line(&mut s, "Rule update", &format!("{}{}", if warn { "WARNING: " } else { "" }, w["text"].as_str().unwrap_or_default()));
    }
    let full = &v["full_verification"];
    let last = if full.is_object() { imvscan::state::verified::text(full) + ". Again: " } else { String::new() };
    line(&mut s, "Full check", &(last + "imvscan report health --full-verify"));

    s += "\nLAST SCAN\n";
    let (any, done) = (&v["last_scan"], &v["last_completed_scan"]);
    if let Some(t) = postponed {
        line(&mut s, "Postponed", t);
    }
    if not_known("postponed_scans") {
        line(&mut s, "Postponed scans", SEE);
    }
    // An alert that cannot be read is not the same as none.
    if not_known("early_findings") {
        line(&mut s, "ALERTS", SEE);
    }
    if any.is_null() {
        let unread = rights_missing
            || not_known("scan_history")
            || not_known("last_scan")
            || matches!(i["checks"]["state_database"].as_str(), Some("fail"));
        line(&mut s, "Status", if unread { "Not checked: the scan history cannot be read" } else { "No previous scan" });
    } else {
        if any["id"] != done["id"] {
            line(&mut s, "Most recent scan", &format!("{} {}", text(any, "id"), text(any, "status")));
        }
        for u in early {
            line(&mut s, "ALERT", &format!("{} ended early, but {}", u.id, u.found()));
            line(&mut s, "See", &u.command());
            line(&mut s, "Ends after", &format!("a complete scan{}:", u.condition()));
            line(&mut s, "", &u.scan_again());
            for d in u.directories() {
                line(&mut s, "DIRECTORY", &d);
            }
        }
        if any["id"] != done["id"] {
            s += "\nLAST COMPLETED SCAN\n";
        }
        if done.is_null() {
            line(&mut s, "Completed scan", if not_known("last_completed_scan") { SEE } else { "None" });
        } else {
            let n = |k: &str| done[k].as_u64().map_or("not recorded".to_string(), |n| n.to_string());
            line(&mut s, "Completed", &dated(text(done, "completed_at")));
            line(&mut s, "Result", text(done, "verdict"));
            line(&mut s, "Files checked", &n("files_scanned"));
            line(&mut s, "Files detected", &n("files_detected"));
            if done["files_test"].as_u64().unwrap_or(0) > 0 {
                line(&mut s, "Test files (EICAR)", &n("files_test"));
            }
            match done["files_other_findings"].as_u64() {
                Some(0) => {}
                Some(n) => line(&mut s, "Other findings", &format!("{n} (files with findings that are not malware; please review)")),
                None => line(&mut s, "Other findings", "not recorded"),
            }
            line(&mut s, "File coverage", text(done, "file_coverage"));
        }
    }
    let _ = write!(s, "\nNEXT STEP\n  {}\n", field(text(v, "next_step")));
    s
}

/// `rules`: the value of [`rules`], which the JSON of this command does not carry.
pub fn signatures_text(v: &Value, rules: &Value) -> String {
    let mut s = String::from("ACTIVE RULES\n");
    if rules.is_null() {
        let none = v["current"].is_null();
        line(
            &mut s,
            "Rule generation",
            if none { "None yet: the first scan prepares the enabled rules" } else { "Its manifest cannot be read: see imvscan doctor" },
        );
    } else {
        line(&mut s, "Rule generation", &format!("{}, prepared {}", text(rules, "generation"), dated(text(rules, "prepared_at"))));
        for (label, k) in [
            ("Received", "received"),
            ("Active", "active"),
            ("Suppressed", "suppressed"),
            ("Unsupported", "unsupported"),
            ("Invalid", "invalid"),
        ] {
            line(&mut s, label, &rules[k].to_string());
        }
        line(&mut s, "File digests", "Not checked (imvscan signatures verify)");
        s += "\nBY PROVIDER\n";
        for p in rules["providers"].as_array().into_iter().flatten() {
            let from = match text(p, "source") {
                "included" => "included",
                "own" => "your own rules",
                "imported" => "imported by you",
                _ => "provider not known here",
            };
            let day = |k: &str, what: &str| p[k].as_str().map(|d| format!("{what} {}", d.get(..10).unwrap_or(d))).unwrap_or_default();
            let (made, imported) = (day("data_date", ", data from"), day("imported_at", " on"));
            line(&mut s, text(p, "provider"), &format!("{} of {} active ({from}{imported}{made})", p["active"], p["received"]));
        }
    }
    s += "\nINCLUDED RULES\n";
    match v["included_rules"]["program_package"].as_str() {
        Some(x) => line(&mut s, "In the program package", x),
        None => line(&mut s, "In the program package", "version not known"),
    }
    included_set(&mut s, v);
    provider_remarks(&mut s, v);
    let all: Vec<&str> = v["generations"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let _ = write!(s, "\nKEPT GENERATIONS\n  {}\n", field(&if all.is_empty() { "none".to_string() } else { all.join(", ") }));
    s
}

/// The providers in use first, then the others. `rules`: the value of [`rules`]. A provider that is not enabled
/// is a choice, not a problem.
pub fn feeds_text(v: &Value, rules: &Value) -> String {
    let active = |id: &str| rules["providers"].as_array().into_iter().flatten().find(|r| r["provider"] == id);
    let row = |s: &mut String, id: &str, kind: &str, enabled: &str, n: &str, date: &str| {
        let _ = writeln!(s, "  {:<LABEL$}{kind:<10}{enabled:<9}{n:<8}{}", field(id), field(date));
    };
    let numbers = |id: &str| match active(id) {
        Some(r) => {
            let imported = r["imported_at"].as_str().map_or("-".to_string(), |d| format!("imported {}", d.get(..10).unwrap_or(d)));
            (r["active"].to_string(), r["data_date"].as_str().map_or(imported, dated))
        }
        None => (if rules.is_null() { "-" } else { "0" }.to_string(), "-".to_string()),
    };
    let all: Vec<&Value> = v["providers"].as_array().into_iter().flatten().collect();
    let (used, other): (Vec<&Value>, Vec<&Value>) = all.into_iter().partition(|p| {
        // Switched on, but nothing of it has arrived: it is not in use.
        let idle = p["enabled"] == true && !rules.is_null() && active(text(p, "id")).is_none();
        p["eligible"] == true && !idle
    });
    let own = active(LOCAL);
    let mut s = String::new();
    for (title, list) in [("IN USE", &used), ("NOT IN USE", &other)] {
        let own = own.filter(|_| title == "IN USE");
        let gap = if s.is_empty() { "" } else { "\n" };
        let _ = writeln!(s, "{gap}{title} ({})", list.len() + usize::from(own.is_some()));
        row(&mut s, "PROVIDER", "KIND", "ENABLED", "RULES", "DATA FROM");
        for p in list {
            let id = text(p, "id");
            let (n, date) = numbers(id);
            let enabled = p["enabled"] == true;
            let kind = if p["acquisition_method"] == BUNDLED { "included" } else { "optional" };
            row(&mut s, id, kind, if enabled { "yes" } else { "no" }, &n, &date);
            if !enabled {
                continue;
            }
            let mut problems: Vec<&str> = p["blocked_by"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            problems.extend(p["warnings"].as_array().into_iter().flatten().map(|w| text(w, "text")));
            if problems.is_empty() && !rules.is_null() && active(id).is_none() {
                problems.push("switched on, but there are no rules of it: import its files, or switch it off");
            }
            for x in problems {
                let _ = writeln!(s, "    Problem: {}", field(x));
            }
        }
        if own.is_some() {
            let (n, _) = numbers(LOCAL);
            row(&mut s, LOCAL, "own", "yes", &n, "-");
        }
    }
    s += "\nWhat arrived from each provider: imvscan feeds status\nDetails of every provider: imvscan feeds list --json\n";
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A user without the rights is told so, and nothing is called a failure; with the rights a failure is one.
    #[test]
    fn missing_rights_are_no_failure() {
        let v = json!({ "version": "1", "mode": "SYSTEM", "installation": { "state": "FAILURE", "checks": { "state_database": "fail" } },
                        "active_generation": null, "rules": null, "last_scan": null, "next_step": "x" });
        let t = status_text(&v, true, &[], None, "");
        assert!(t.contains("lacks the rights") && t.contains("sudo imvscan status"), "{t}");
        assert!(!t.to_uppercase().contains("FAILURE") && !t.contains("None yet") && !t.contains("No previous scan"), "{t}");
        let t = status_text(&v, false, &[], None, "");
        assert!(t.contains("Failure: see imvscan doctor") && t.contains("None yet") && !t.contains("rights"), "{t}");
    }

    /// A problem of an enabled provider is shown; a provider that is switched off has none; no licence is judged.
    #[test]
    fn a_problem_is_shown_only_for_an_enabled_provider() {
        let mut p = json!({ "id": "x", "name": "X", "eligible": true, "enabled": true, "acquisition_method": "local", "license_model": "commercial",
                            "credential": "present", "blocked_by": [] });
        let rules = json!({ "providers": [{ "provider": "x", "active": 7, "data_date": "2026-01-02T03:04:05.000Z" }] });
        let show = |p: &Value, r: &Value| feeds_text(&json!({ "providers": [p] }), r);
        let t = show(&p, &rules);
        assert!(
            t.contains("optional  yes      7       2026-01-02 (") && !t.contains("Problem") && !t.to_lowercase().contains("licen"),
            "{t}"
        );
        assert!(show(&p, &json!({ "providers": [] })).contains("Problem: switched on, but there are no rules of it"));
        assert!(!show(&p, &Value::Null).contains("Problem"), "nothing is prepared yet");
        p["warnings"] = json!([{ "text": "download\u{1b}[2J failed" }]);
        let t = show(&p, &rules);
        assert!(t.contains("Problem: download") && !t.contains('\u{1b}'), "{t}");
        p["eligible"] = json!(false);
        p["blocked_by"] = json!(["credential missing"]);
        assert!(show(&p, &rules).contains("Problem: credential missing"));
        p["enabled"] = json!(false);
        assert!(!show(&p, &rules).contains("Problem"));
        let v = json!({ "current": "1", "generations": ["1"], "not_used": [{ "provider": "x", "reasons": ["no data"] }] });
        assert!(signatures_text(&v, &Value::Null).contains("x: no data"));
    }
}
