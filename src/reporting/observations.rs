// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Observations of a report for people: text section and HTML section
// Implements: ADR-043, ADR-044
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — observation rendering
// =============================================================================
//! The `observations` block of a report for people, as text and for the HTML page. It is shown apart
//! from the detected files and says what it is. Bounded; every value from outside is escaped.

use std::fmt::Write as _;

use serde_json::Value;

use super::escape::field;
use super::html::{row, rows};

/// Files, and contents in several sites, shown as text.
const TEXT_MAX: usize = 20;
/// The same on the HTML page.
const HTML_MAX: usize = 200;

pub(super) fn number(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

pub(super) fn files(n: u64) -> String {
    format!("{n} {}", if n == 1 { "file" } else { "files" })
}

/// A path; if it is not valid UTF-8, with its exact bytes (not escaped).
pub(super) fn name(p: &Value) -> String {
    let path = p["path"].as_str().unwrap_or("unknown");
    p["path_hex"].as_str().map_or(path.to_string(), |h| format!("{path} (not valid UTF-8; bytes in hex: {h})"))
}

pub(super) fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

/// What is said about one observed file.
fn remarks(f: &Value) -> Vec<String> {
    let mut v: Vec<String> = list(&f["observations"]).iter().map(|o| o["reason"].as_str().unwrap_or("unknown").to_string()).collect();
    if f["detected"] == true {
        v.push("A rule matched this file too: see the detected files".into());
    }
    if f["detected_in_same_directory"] == true {
        v.push("A rule matched another file in the same directory".into());
    }
    v
}

fn same_title(x: &Value) -> String {
    format!("The same content in {} sites ({})", number(&x["sites"]), files(number(&x["files"])))
}

/// What the lists leave out and what was not examined.
fn gaps(o: &Value, max: usize) -> Vec<String> {
    let mut v = Vec::new();
    let mut add = |n: u64, text: &str| {
        if n > 0 {
            v.push(format!("{} {text}", files(n)));
        }
    };
    let hidden = |k: &str| list(&o[k]).len().saturating_sub(max) as u64;
    add(hidden("files") + number(&o["files_omitted"]), "more with observations, not shown here");
    add(number(&o["compiled_templates"]), "in the directory of compiled templates of Drupal, not listed");
    add(
        number(&o["files_reused_from_cache"]),
        "not examined: unchanged since an earlier scan and not read again (scan with --full to include them)",
    );
    add(number(&o["files_not_fully_read"]), "not examined: not read completely");
    add(number(&o["files_not_compared"]), "not compared between sites: limit reached");
    add(number(&o["detections_not_compared"]), "with a detection not compared with their directory: limit reached");
    let same = hidden("same_content") + number(&o["same_content_omitted"]);
    if same > 0 {
        v.push(format!("{same} more contents found in several sites, not shown here"));
    }
    v
}

/// Text section; nothing if the report has no such block.
pub fn text(o: &Value) -> String {
    let mut s = String::new();
    if !o.is_object() {
        return s;
    }
    let n = number(&o["files_observed"]);
    let not_examined = number(&o["files_reused_from_cache"]);
    let said = match n {
        // Nothing is known about a file that was not read again.
        0 if not_examined > 0 => {
            let what = if not_examined == 1 { "1 file was" } else { &format!("{not_examined} files were") };
            format!("not known, {what} not examined again (add --full)")
        }
        0 => "none".into(),
        n => files(n),
    };
    let _ = writeln!(s, "OBSERVATIONS: {said}");
    let _ = writeln!(s, "  {}.", field(o["note"].as_str().unwrap_or_default()));
    for f in list(&o["files"]).iter().take(TEXT_MAX) {
        let _ = writeln!(s, "  OBSERVED   {}", field(&name(f)));
        for r in remarks(f) {
            let _ = writeln!(s, "    {}", field(&r));
        }
    }
    for x in list(&o["same_content"]).iter().take(TEXT_MAX) {
        let _ = writeln!(s, "  {}", same_title(x));
        for e in list(&x["examples"]) {
            let _ = writeln!(s, "    {}", field(&name(e)));
        }
        if number(&x["sites_omitted"]) > 0 {
            let _ = writeln!(s, "    ... {} more sites", number(&x["sites_omitted"]));
        }
    }
    for g in gaps(o, TEXT_MAX) {
        let _ = writeln!(s, "  Note: {g}");
    }
    s
}

/// Section of the HTML page; nothing if the report has no such block.
pub(super) fn section(s: &mut String, o: &Value) {
    if !o.is_object() {
        return;
    }
    let _ = writeln!(s, "<h2>Observations ({}), not detections</h2>\n<table>", number(&o["files_observed"]));
    row(s, "Meaning", o["note"].as_str().unwrap_or_default());
    for f in list(&o["files"]).iter().take(HTML_MAX) {
        let mut v = vec![name(f)];
        v.extend(remarks(f));
        rows(s, "Observed", &v, "none");
    }
    for x in list(&o["same_content"]).iter().take(HTML_MAX) {
        let mut v = vec![same_title(x)];
        v.extend(list(&x["examples"]).iter().map(name));
        if number(&x["sites_omitted"]) > 0 {
            v.push(format!("{} more sites", number(&x["sites_omitted"])));
        }
        rows(s, "Several sites", &v, "none");
    }
    rows(s, "Left out", &gaps(o, HTML_MAX), "nothing");
    s.push_str("</table>\n");
}
