// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PHP analysis block of a report for people: text section and HTML section
// Implements: ADR-043, ADR-044
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — rendering of the PHP analysis
// =============================================================================
//! The informational part of the `php_analysis` block for people, as text and for the HTML page. The
//! suspicious structures are not repeated here: they are shown with their file, in the list of the
//! suspicious or of the detected files. Bounded; every value from outside is escaped.

use std::fmt::Write as _;

use serde_json::Value;

use super::escape::field;
use super::html::{row, rows};
use super::observations::{files, list, name, number};

/// What an entry of this section means.
const MEANING: &str = "These structures also occur in legitimate software. They are neither detections nor suspicious files, \
     and they do not change the result or the exit code";
/// Files shown as text.
const TEXT_MAX: usize = 20;
/// The same on the HTML page.
const HTML_MAX: usize = 200;

fn informational(o: &Value) -> bool {
    o["level"] == "informational"
}

/// Files with an informational structure.
fn shown(o: &Value) -> Vec<&Value> {
    list(&o["files"]).iter().filter(|f| list(&f["observations"]).iter().any(informational)).collect()
}

/// What is said about one file.
fn remarks(f: &Value) -> Vec<String> {
    let line = |o: &Value| {
        let source = o["source_line"].as_u64().filter(|n| *n != number(&o["line"]));
        let source = source.map_or(String::new(), |n| format!(" (the data comes from line {n})"));
        format!("Line {}: {}{source}", number(&o["line"]), o["reason"].as_str().unwrap_or("unknown"))
    };
    let mut v: Vec<String> = list(&f["observations"]).iter().filter(|o| informational(o)).map(line).collect();
    if number(&f["observations_omitted"]) > 0 {
        v.push(format!("{} more structures in this file", number(&f["observations_omitted"])));
    }
    if f["incomplete"] == true {
        v.push("The file was not analysed to the end".into());
    }
    if f["detected"] == true {
        v.push("A rule matched this file too: see the detected files".into());
    } else if list(&f["observations"]).iter().any(|o| o["level"] == "suspicious") {
        v.push("This file is suspicious: see the suspicious files".into());
    }
    v
}

fn incomplete(f: &Value) -> String {
    format!("{}: {}", name(f), f["reason"].as_str().unwrap_or("unknown"))
}

/// What was not analysed and what the lists leave out.
fn gaps(o: &Value, max: usize) -> Vec<String> {
    let more = list(&o["incomplete_files"]).len().saturating_sub(max) as u64 + number(&o["incomplete_files_omitted"]);
    let listed = shown(o).len().min(max) as u64;
    [
        (number(&o["files_with_informational"]).saturating_sub(listed), "more with such structures, not shown here"),
        (more, "more not analysed to the end, not shown here"),
        (number(&o["files_not_fully_read"]), "not analysed: not read completely"),
        (
            number(&o["documents_unterminated"]),
            "with quoted PHP code, such as a manual: analysed up to a string or comment that does not end",
        ),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, text)| format!("{} {text}", files(*n)))
    .collect()
}

/// Text section; nothing if the report has no such block or the block has nothing to say here.
pub fn text(o: &Value) -> String {
    let mut s = String::new();
    if !o.is_object() {
        return s;
    }
    let n = number(&o["files_with_informational"]);
    if n == 0 && list(&o["incomplete_files"]).is_empty() {
        return s;
    }
    let _ = writeln!(s, "PHP ANALYSIS, informational: {}", if n == 0 { "no structures found".into() } else { files(n) });
    let _ = writeln!(s, "  {MEANING}.");
    let state = if o["complete"] == true { "complete" } else { "INCOMPLETE" };
    let _ = writeln!(s, "  Analysis: {state}, {} with PHP code", files(number(&o["files_analysed"])));
    for f in shown(o).into_iter().take(TEXT_MAX) {
        let _ = writeln!(s, "  STRUCTURE  {}", field(&name(f)));
        for r in remarks(f) {
            let _ = writeln!(s, "    {}", field(&r));
        }
    }
    for f in list(&o["incomplete_files"]).iter().take(TEXT_MAX) {
        let _ = writeln!(s, "  Not analysed to the end: {}", field(&incomplete(f)));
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
    let _ = writeln!(s, "<h2>PHP analysis, informational ({})</h2>\n<table>", number(&o["files_with_informational"]));
    row(s, "Meaning", MEANING);
    row(s, "Analysis", if o["complete"] == true { "complete" } else { "incomplete" });
    for f in shown(o).into_iter().take(HTML_MAX) {
        let mut v = vec![name(f)];
        v.extend(remarks(f));
        rows(s, "Structure", &v, "none");
    }
    let v: Vec<String> = list(&o["incomplete_files"]).iter().take(HTML_MAX).map(incomplete).collect();
    rows(s, "Not to the end", &v, "none");
    rows(s, "Left out", &gaps(o, HTML_MAX), "nothing");
    s.push_str("</table>\n");
}
