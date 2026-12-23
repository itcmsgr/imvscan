// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: One persisted report as a self-contained static HTML page
// Implements: ADR-044, ADR-043
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — page rendering
// =============================================================================
//! One persisted report as a self-contained HTML page.
//!
//! Static: no script, no form, no remote resource; the only style is in the page, and a content
//! security policy forbids everything else. Every value of the report goes through
//! `reporting::escape::html`. The page is bounded and states what it leaves out.

use std::fmt::{Display, Write as _};

use serde_json::Value;

use super::compare::Comparison;
use super::escape::html;
use super::operator::{Facts, Head, detected, groups_of_report, overview, owner_text, rule_metadata_text, view_text};

/// Detected files shown on the page.
pub const FILES_HTML_MAX: usize = 1000;
/// Rules shown per file, and files per category of the comparison.
const LIST_HTML_MAX: usize = 100;

const STYLE: &str = "body{font:15px/1.5 sans-serif;max-width:70em;margin:2em auto;padding:0 1em;color:#1b1b1b;background:#fff}\
    h1{font-size:1.5em}h2{font-size:1.2em;margin-top:2em;border-bottom:1px solid #bbb}h3{font-size:1em;margin:1.5em 0 .3em}\
    table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.3em .6em;border-bottom:1px solid #ddd}\
    th{width:11em;font-weight:600}h3,td,li{overflow-wrap:anywhere}ul{margin:0;padding-left:1.2em}code{font-family:monospace}";

/// A table row with an escaped value.
fn row(s: &mut String, label: &str, value: impl Display) {
    let _ = writeln!(s, "<tr><th>{label}</th><td>{}</td></tr>", html(&value.to_string()));
}

/// A table row with a list of escaped values.
fn rows(s: &mut String, label: &str, values: &[String], none: &str) {
    if values.is_empty() {
        return row(s, label, none);
    }
    let items: String = values.iter().map(|v| format!("<li>{}</li>", html(v))).collect();
    let _ = writeln!(s, "<tr><th>{label}</th><td><ul>{items}</ul></td></tr>");
}

fn file_section(s: &mut String, f: &Value) {
    let text = |k: &str, none: &str| f[k].as_str().unwrap_or(none).to_string();
    let _ = writeln!(s, "<h3><code>{}</code></h3>\n<table>", html(&text("path", "")));
    if f["path_lossy"] == true {
        row(s, "Path", "not valid UTF-8; the replacement characters mark bytes that cannot be shown");
    }
    row(s, "Size", f["size"].as_u64().map_or("not recorded".to_string(), |n| format!("{n} bytes")));
    row(s, "Owner", owner_text(f));
    row(s, "Modified", text("modified_at", "not recorded"));
    row(s, "SHA-256", text("sha256", "not computed"));
    if f["coverage"] == "PARTIAL" {
        row(s, "Note", "This file was not fully checked; other rules may match too");
    }
    let rules = f["findings"].as_array().map(Vec::as_slice).unwrap_or_default();
    let mut v: Vec<String> = Vec::new();
    for x in rules.iter().take(LIST_HTML_MAX) {
        let t = |k: &str| x[k].as_str().unwrap_or("unknown");
        let mut l = format!("{} (provider {}, {} rule){}", t("rule_id"), t("provider"), t("engine"), view_text(x));
        if let Some(a) = x["author"].as_str() {
            let _ = write!(l, ", rule author: {a}");
        }
        let meta = rule_metadata_text(x);
        if !meta.is_empty() {
            let _ = write!(l, ", {meta}");
        }
        v.push(l);
    }
    if rules.len() > LIST_HTML_MAX {
        v.push(format!("{} more not shown", rules.len() - LIST_HTML_MAX));
    }
    rows(s, "Matched rules", &v, "none");
    s.push_str("</table>\n");
}

/// Identical files (only when the scan looked for them), bounded.
fn duplicate_section(s: &mut String, d: &Value) {
    if !d.is_object() {
        return;
    }
    let list = |v: &Value| -> Vec<Value> { v.as_array().cloned().unwrap_or_default() };
    let name = |p: &Value| {
        let path = p["path"].as_str().unwrap_or("unknown");
        p["path_hex"].as_str().map_or(path.to_string(), |h| format!("{path} (not valid UTF-8; bytes in hex: {h})"))
    };
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    // `omitted`: counted in the report, but not listed there either.
    let bounded = |mut l: Vec<String>, omitted: u64| {
        let more = l.len().saturating_sub(LIST_HTML_MAX) as u64 + omitted;
        l.truncate(LIST_HTML_MAX);
        if more > 0 {
            l.push(format!("{more} more not shown"));
        }
        l
    };
    let bytes = |v: &Value| v.as_u64().map_or("unknown".to_string(), |n| n.to_string());
    let _ = writeln!(s, "<h2>Identical files</h2>\n<table>");
    row(s, "Analysis", if d["complete"] == true { "complete" } else { "incomplete" });
    let (groups, unresolved, links) = (list(&d["groups"]), list(&d["unresolved"]), list(&d["hardlinks"]));
    for g in groups.iter().take(LIST_HTML_MAX) {
        let space = g["recoverable_bytes"].as_u64().map_or("physical sharing unknown".to_string(), |n| format!("{n} bytes recoverable"));
        let mut l = vec![format!("{} bytes each, {space}, SHA-256 {}", bytes(&g["size"]), g["sha256"].as_str().unwrap_or("unknown"))];
        for c in list(&g["copies"]) {
            l.extend(
                list(&c["paths"])
                    .iter()
                    .enumerate()
                    .map(|(i, p)| format!("{}{}", name(p), if i > 0 { " (hardlink of the path above)" } else { "" })),
            );
        }
        let omitted = n(&g["copies_omitted"]) + list(&g["copies"]).iter().map(|c| n(&c["paths_omitted"])).sum::<u64>();
        rows(s, "Identical", &bounded(l, omitted), "none");
    }
    for g in unresolved.iter().take(LIST_HTML_MAX) {
        let mut l = vec![format!("{} bytes each, {} bytes not verified", bytes(&g["size"]), bytes(&g["bytes_to_verify"]))];
        l.extend(list(&g["members"]).iter().map(|m| format!("{}: {}", name(m), m["cause"].as_str().unwrap_or("unknown"))));
        rows(s, "Not compared", &bounded(l, n(&g["members_omitted"])), "none");
    }
    for g in links.iter().take(LIST_HTML_MAX) {
        rows(s, "Hardlinks of one file", &bounded(list(&g["paths"]).iter().map(name).collect(), n(&g["paths_omitted"])), "none");
    }
    let omitted: u64 = ["groups_omitted", "unresolved_omitted", "hardlinks_omitted"].iter().map(|k| n(&d[*k])).sum();
    let more = [&groups, &unresolved, &links].iter().map(|v| v.len().saturating_sub(LIST_HTML_MAX) as u64).sum::<u64>() + omitted;
    if more > 0 {
        let json = if omitted == 0 { "all of them".to_string() } else { format!("{} of them", more - omitted) };
        row(s, "Not shown", format!("{more} more groups. The JSON report lists {json}."));
    }
    s.push_str("</table>\n");
}

/// The page for report `v` and its comparison with the previous scan.
pub fn page(v: &Value, compared: &Comparison) -> String {
    let (h, o) = (Head::from_report(v), overview(&Facts::from_report(v)));
    let id = html(v["scan_id"].as_str().unwrap_or("unknown"));
    let mut s = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n<title>iMVScan report {id}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
         <h1>iMVScan report {id}</h1>\n<h2>Summary</h2>\n<table>\n"
    );
    row(&mut s, "Result", format!("{}  [{}, exit {}]", o.headline, h.result, h.exit_code));
    row(&mut s, "Scanned", h.roots.join(", "));
    row(&mut s, "Files checked", h.files_scanned);
    row(&mut s, "Time", format!("{} to {}", h.started_at, h.completed_at));
    rows(&mut s, "Needs attention", &o.attention.iter().map(|n| n.text.clone()).collect::<Vec<_>>(), "nothing");
    rows(&mut s, "Not checked", &o.not_checked.iter().map(|n| n.text.clone()).collect::<Vec<_>>(), "nothing was left out");
    if let Some(d) = &o.duplicates {
        row(&mut s, "Duplicates", &d.text);
    }
    rows(&mut s, "Next step", &o.next_steps.iter().map(|n| n.text.clone()).collect::<Vec<_>>(), "see the details below");
    s.push_str("</table>\n");

    s.push_str("<h2>Compared with the previous scan</h2>\n<table>\n");
    row(&mut s, "Change", compared.line());
    for r in compared.remarks() {
        row(&mut s, "Note", r);
    }
    if let Some(c) = &compared.changes {
        for (label, f) in [("New", &c.new), ("Still present", &c.still_present), ("Gone", &c.gone), ("Not verified", &c.not_verified)] {
            let mut l: Vec<String> = f.files.iter().take(LIST_HTML_MAX).map(|x| format!("{}{}", x.path, x.remark())).collect();
            if f.count > LIST_HTML_MAX as u64 {
                l.push(format!("{} more not shown", f.count - LIST_HTML_MAX as u64));
            }
            rows(&mut s, label, &l, "none");
        }
    }
    s.push_str("</table>\n");

    let g = groups_of_report(v);
    if g.total > 1 {
        s.push_str("<h2>Detected files by site or directory</h2>\n<table>\n");
        for x in &g.groups {
            let _ = writeln!(s, "<tr><th>{} file(s)</th><td><code>{}</code> ({})</td></tr>", x.files, html(&x.path), x.kind);
        }
        if g.groups_omitted > 0 {
            row(&mut s, "Not shown", format!("{} more with {} file(s)", g.groups_omitted, g.files_omitted));
        }
        s.push_str("</table>\n");
    }

    let total = detected(v).count();
    let _ = writeln!(s, "<h2>Detected files ({total})</h2>");
    for f in detected(v).take(FILES_HTML_MAX) {
        file_section(&mut s, f);
    }
    if total > FILES_HTML_MAX {
        let _ = writeln!(s, "<p>Not shown: {} more detected files. The JSON report lists every file.</p>", total - FILES_HTML_MAX);
    }

    duplicate_section(&mut s, &v["duplicates"]);
    s.push_str("<h2>Signatures</h2>\n<table>\n");
    row(&mut s, "Generation", v["options"]["generation"].as_str().unwrap_or("not recorded"));
    for p in v["signatures"]["providers"].as_array().into_iter().flatten() {
        let t = |k: &str| p[k].as_str().unwrap_or("unknown");
        let version = match p["version_date"].as_str() {
            Some(d) => format!("{} ({d})", t("version")),
            None => t("version").to_string(),
        };
        let line = format!("version {version}, {} of {} received rules active", p["rules_active"], p["rules_received"]);
        let _ = writeln!(s, "<tr><th>{}</th><td>{}</td></tr>", html(t("provider")), html(&line));
    }
    s.push_str("</table>\n");
    let engine = html(v["build"]["engine_version"].as_str().unwrap_or("unknown"));
    let _ = writeln!(s, "<p>iMVScan {engine}. Report only: no file was changed, moved or deleted.</p>\n</body>\n</html>");
    s
}
