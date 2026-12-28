// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Local integrity baseline in a scan report, as text and HTML
// Implements: ADR-079
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — rendering of the comparison
// =============================================================================
//! The `baseline_integrity` block of a report for people, as text and for the HTML page. It is shown apart
//! from the detected files. Bounded; every value from outside is escaped.

use std::fmt::Write as _;

use serde_json::Value;

use super::escape::field;
use super::html::{row, rows};
use crate::intel::baseline::GAPS;

/// Objects of each kind shown as text.
const TEXT_MAX: usize = 20;

/// The lists: key, total, label.
const LISTS: &[(&str, &str, &str)] = &[
    ("verified_to_review", "verified_to_review_total", "VERIFIED"),
    ("modified_listed", "modified", "MODIFIED"),
    ("unexpected_listed", "unexpected", "UNEXPECTED"),
    ("missing_listed", "missing", "MISSING"),
    ("unverifiable_listed", "unverifiable", "UNVERIFIABLE"),
];

fn number(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn text_of<'v>(v: &'v Value, key: &str) -> &'v str {
    v[key].as_str().unwrap_or("unknown")
}

/// A path, with its exact bytes if it is not valid UTF-8 (not escaped).
fn name(p: &Value) -> String {
    let mut s = text_of(p, "path").to_string();
    if let Some(h) = p["path_hex"].as_str() {
        let _ = write!(s, " (not valid UTF-8; bytes in hex: {h})");
    }
    s
}

/// One change with the values before and now.
fn change(what: &str, p: &Value) -> String {
    let (before, now) = (&p["before"], &p["now"]);
    let from_to = |k: &str| format!("{} -> {}", plain(&before[k]), plain(&now[k]));
    match what {
        "type" => format!("type {}", from_to("kind")),
        "content" if before["size"] != now["size"] => format!("content, size {}", from_to("size")),
        "mode" => format!("mode {}", from_to("mode")),
        "owner" => format!("owner {}", from_to("uid")),
        "group" => format!("group {}", from_to("gid")),
        "target" => format!("target {} -> {}", name(&before["target"]), name(&now["target"])),
        other => other.to_string(),
    }
}

fn plain(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_string)
}

/// The statements about an object and then its name: a name cannot pretend to be one of them.
fn object(p: &Value) -> String {
    let mut known: Vec<String> = list(&p["changed"]).iter().filter_map(Value::as_str).map(|c| change(c, p)).collect();
    if let Some(r) = p["reason"].as_str() {
        known.push(GAPS.iter().find(|(_, id, _)| *id == r).map_or(r, |(_, _, text)| text).to_string());
    }
    if let Some(d) = p["detection"].as_str() {
        known.push(format!("detection: {}", d.replace('_', " ")));
    }
    let state = if p["now"].is_object() { &p["now"] } else { &p["before"] };
    let kind = state["kind"].as_str().filter(|k| *k != "file").map(|k| format!("{k} ")).unwrap_or_default();
    let same = if p["same_content_as"].is_object() {
        format!(" (same content as the missing {})", name(&p["same_content_as"]))
    } else {
        String::new()
    };
    let known = if known.is_empty() { String::new() } else { format!("{}: ", known.join(", ")) };
    format!("{known}{kind}{}{same}", name(p))
}

/// What the block says in one sentence, without the name of the directory.
fn result(o: &Value) -> String {
    let n = |k: &str| number(&o[k]);
    match text_of(o, "action") {
        "created" => {
            let count = |k: &str, one: &str, many: &str| format!("{} {}", n(k), if n(k) == 1 { one } else { many });
            format!(
                "made, with {}, {}, {} and {}",
                count("files", "file", "files"),
                count("directories", "directory", "directories"),
                count("links", "link", "links"),
                count("other", "other", "others")
            )
        }
        "not_created" => format!("NOT MADE: {}", text_of(o, "problem")),
        _ => {
            let mut s = format!(
                "{} VERIFIED, {} MODIFIED, {} UNEXPECTED, {} MISSING, {} UNVERIFIABLE",
                n("verified"),
                n("modified"),
                n("unexpected"),
                n("missing"),
                n("unverifiable")
            );
            if let Some(p) = o["problem"].as_str() {
                let _ = write!(s, "; the comparison is incomplete ({p}), {} objects were not reached", n("not_reached"));
            }
            s
        }
    }
}

/// Remarks below the result.
fn notes(o: &Value) -> Vec<String> {
    let mut v = Vec::new();
    let incomplete = number(&o["incomplete_entries"]);
    if incomplete > 0 && o["action"] != "not_created" {
        v.push(format!("{incomplete} objects of the baseline could not be read completely when it was made: they stay UNVERIFIABLE"));
    }
    let before = number(&o["detected_when_created_total"]);
    match text_of(o, "action") {
        "created" if before > 0 => v.push(format!(
            "{before} files of this baseline are detected or suspicious. They are part of it: make a new baseline after they are dealt with"
        )),
        "created" => {}
        _ if before > 0 => {
            let files: Vec<String> = list(&o["detected_when_created"])
                .iter()
                .take(TEXT_MAX)
                .map(|p| format!("{}: {}", text_of(p, "detection"), name(p)))
                .collect();
            let more = before.saturating_sub(files.len() as u64);
            let more = if more > 0 { format!(" and {more} more") } else { String::new() };
            v.push(format!("Detected or suspicious when the baseline was made: {}{more}", files.join(", ")));
        }
        _ => {}
    }
    v
}

/// Text section; nothing if the report has no such block.
pub fn text(o: &Value) -> String {
    let mut s = String::new();
    if !o.is_object() {
        return s;
    }
    let _ = writeln!(s, "BASELINE INTEGRITY: {} {}", field(text_of(o, "name")), field(&result(o)));
    let _ = writeln!(s, "  {}.", field(text_of(o, "note")));
    let _ = writeln!(s, "  Directory  {}", field(&name(&o["directory"])));
    if let Some(t) = o["created_at"].as_str() {
        let _ = writeln!(s, "  Made       {}", field(t));
    }
    if let Some(t) = o["seal"].as_str() {
        let _ = writeln!(s, "  Seal       {}", field(t));
    }
    for n in notes(o) {
        let _ = writeln!(s, "  Note: {}", field(&n));
    }
    for (key, total, label) in LISTS {
        let shown: Vec<String> = list(&o[*key]).iter().take(TEXT_MAX).map(object).collect();
        for v in &shown {
            let _ = writeln!(s, "    {label:<12} {}", field(v));
        }
        let more = number(&o[*total]).saturating_sub(shown.len() as u64);
        if more > 0 {
            let _ = writeln!(s, "    {label:<12} ... and {more} more");
        }
    }
    s
}

/// Section of the HTML page; nothing if the report has no such block.
pub(super) fn section(s: &mut String, o: &Value) {
    if !o.is_object() {
        return;
    }
    s.push_str("<h2>Baseline integrity, not detections</h2>\n<table>");
    row(s, "Meaning", text_of(o, "note"));
    row(s, "Baseline", format!("{}: {}", text_of(o, "name"), result(o)));
    row(s, "Directory", name(&o["directory"]));
    row(s, "Made", o["created_at"].as_str().unwrap_or("not made"));
    if let Some(t) = o["seal"].as_str() {
        row(s, "Seal", t);
    }
    for n in notes(o) {
        row(s, "Note", n);
    }
    for (key, total, label) in LISTS {
        let mut v: Vec<String> = list(&o[*key]).iter().map(object).collect();
        let more = number(&o[*total]).saturating_sub(v.len() as u64);
        if more > 0 {
            v.push(format!("... and {more} more"));
        }
        if !v.is_empty() {
            rows(s, label, &v, "none");
        }
    }
    s.push_str("</table>\n");
}
