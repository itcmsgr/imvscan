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
use super::operator::{
    Facts, Head, detected, groups_of_report, made_by_text, overview, owner_text, rule_metadata_text, suspicion_text, suspicious, view_text,
};
use super::other::{ABOUT, HEADING, class_label, entries, status};
use crate::generation::eligibility::provider_name;

/// Detected files shown on the page, and suspicious files.
pub const FILES_HTML_MAX: usize = 1000;
/// Rules shown per file, and files per category of the comparison.
const LIST_HTML_MAX: usize = 100;

const STYLE: &str = "body{font:15px/1.5 sans-serif;max-width:70em;margin:2em auto;padding:0 1em;color:#1b1b1b;background:#fff}\
    h1{font-size:1.5em}h2{font-size:1.2em;margin-top:2em;border-bottom:1px solid #bbb}h3{font-size:1em;margin:1.5em 0 .3em}\
    table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.3em .6em;border-bottom:1px solid #ddd}\
    th{width:11em;font-weight:600}h3,td,li{overflow-wrap:anywhere}ul{margin:0;padding-left:1.2em}code{font-family:monospace}";

/// A table row with an escaped value.
pub(super) fn row(s: &mut String, label: &str, value: impl Display) {
    let _ = writeln!(s, "<tr><th>{label}</th><td>{}</td></tr>", html(&value.to_string()));
}

/// A table row with a list of escaped values.
pub(super) fn rows(s: &mut String, label: &str, values: &[String], none: &str) {
    if values.is_empty() {
        return row(s, label, none);
    }
    let items: String = values.iter().map(|v| format!("<li>{}</li>", html(v))).collect();
    let _ = writeln!(s, "<tr><th>{label}</th><td><ul>{items}</ul></td></tr>");
}

/// Matched rules as list items, bounded. With their class if they are not for malware.
fn rule_items(rules: &Value, other: bool) -> Vec<String> {
    let rules = rules.as_array().map(Vec::as_slice).unwrap_or_default();
    let mut v: Vec<String> = Vec::new();
    for x in rules.iter().take(LIST_HTML_MAX) {
        let t = |k: &str| x[k].as_str().unwrap_or("unknown");
        let class = if other { format!("{}: ", class_label(x)) } else { String::new() };
        let mut l = format!("{class}{} (provider {}, {} rule){}", t("rule_id"), t("provider"), t("engine"), view_text(x));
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
        let rest = &rules[LIST_HTML_MAX..];
        v.push(format!("{} more not shown ({})", rest.len(), made_by_text(rest)));
    }
    v
}

/// `other`: the file is listed for its other findings.
fn file_section(s: &mut String, f: &Value, other: bool) {
    let text = |k: &str, none: &str| f[k].as_str().unwrap_or(none).to_string();
    let _ = writeln!(s, "<h3><code>{}</code></h3>\n<table>", html(&text("path", "")));
    if f["path_lossy"] == true {
        row(s, "Path", "not valid UTF-8; the replacement characters mark bytes that cannot be shown");
    }
    if other {
        row(s, "Status", status(f));
    }
    row(s, "Size", f["size"].as_u64().map_or("not recorded".to_string(), |n| format!("{n} bytes")));
    row(s, "Owner", owner_text(f));
    row(s, "Modified", text("modified_at", "not recorded"));
    row(s, "SHA-256", text("sha256", "not computed"));
    if f["coverage"] == "PARTIAL" {
        row(s, "Note", "This file was not fully checked; there may be more");
    }
    if other {
        rows(s, "Matched rules", &rule_items(&f["other_findings"], true), "none");
        s.push_str("</table>\n");
        return;
    }
    rows(s, "Matched rules", &rule_items(&f["findings"], false), "none");
    let strong = f["suspicious"].as_array().map(Vec::as_slice).unwrap_or_default();
    if !strong.is_empty() {
        let mut v: Vec<String> = strong.iter().take(LIST_HTML_MAX).map(suspicion_text).collect();
        if strong.len() > LIST_HTML_MAX {
            v.push(format!("{} more not shown", strong.len() - LIST_HTML_MAX));
        }
        rows(s, "Suspicious code", &v, "none");
    }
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
        if n(&g["copies_detected"]) + n(&g["copies_suspicious"]) > 0 {
            l.push(format!("Review: {} of these copies detected, {} suspicious", n(&g["copies_detected"]), n(&g["copies_suspicious"])));
        }
        if n(&g["sites_total"]) > 1 {
            let sites: Vec<String> = list(&g["sites"]).iter().map(|x| format!("{}: {}", n(&x["copies"]), name(x))).collect();
            l.push(format!("In {} sites (copies: site): {}", n(&g["sites_total"]), sites.join(", ")));
        }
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

/// The page for report `v` and its comparison with the previous scan. `alerts`: what other scans found, that this one does not show.
pub fn page(v: &Value, compared: &Comparison, alerts: &[Vec<String>]) -> String {
    let (h, o) = (Head::from_report(v), overview(&Facts::from_report(v)));
    let id = html(v["scan_id"].as_str().unwrap_or("unknown"));
    let product = html(&format!("{} ({})", super::product_line(), super::build_identity().short()));
    let mut s = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n<title>iMVScan report {id}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
         <p>{product}</p>\n<h1>iMVScan report {id}</h1>\n<h2>Summary</h2>\n<table>\n"
    );
    for a in alerts {
        rows(&mut s, "ALERT", a, "");
    }
    row(&mut s, "Result", format!("{}  [{}, exit {}]", o.headline, super::result_word(h.result), h.exit_code));
    for (label, value) in h.numbers() {
        row(&mut s, label, value);
    }
    row(&mut s, "Scanned", h.roots.join(", "));
    row(&mut s, "Files", h.files_text());
    row(&mut s, "Time", format!("{} to {}", h.started_at, h.completed_at));
    rows(&mut s, "Statements", &o.statements.iter().map(|x| x.text.clone()).collect::<Vec<_>>(), "not recorded");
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
    if let Some(t) = compared.test_files_line() {
        row(&mut s, "Test files", t);
    }
    if let Some(c) = &compared.changes {
        for (label, f) in c.lists() {
            if f.count == 0 && ["Suspicious", "Class", "Other"].iter().any(|l| label.starts_with(l)) {
                continue;
            }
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
        file_section(&mut s, f, false);
    }
    if total > FILES_HTML_MAX {
        let rest = detected(v).skip(FILES_HTML_MAX).flat_map(|f| f["findings"].as_array().into_iter().flatten());
        let _ = writeln!(
            s,
            "<p>Not shown: {} more detected files ({}). The JSON report lists every file.</p>",
            total - FILES_HTML_MAX,
            html(&made_by_text(rest))
        );
    }

    let total = suspicious(v).count();
    if total > 0 {
        let _ = writeln!(
            s,
            "<h2>Suspicious files ({total})</h2>\n<p>No malware rule matched these files. The PHP analysis found code that runs data from outside or hidden data.</p>"
        );
    }
    for f in suspicious(v).take(FILES_HTML_MAX) {
        file_section(&mut s, f, false);
    }
    if total > FILES_HTML_MAX {
        let _ = writeln!(s, "<p>Not shown: {} more suspicious files. The JSON report lists every file.</p>", total - FILES_HTML_MAX);
    }

    let total = entries(v).count();
    if total > 0 {
        let _ = writeln!(s, "<h2>{HEADING} ({total})</h2>\n<p>{}</p>", html(ABOUT));
    }
    for f in entries(v).take(FILES_HTML_MAX) {
        file_section(&mut s, f, true);
    }
    if total > FILES_HTML_MAX {
        let rest = entries(v).skip(FILES_HTML_MAX).flat_map(|f| f["other_findings"].as_array().into_iter().flatten());
        let _ = writeln!(
            s,
            "<p>Not shown: {} more files with other findings ({}). The JSON report lists every file.</p>",
            total - FILES_HTML_MAX,
            html(&made_by_text(rest))
        );
    }

    let tests = super::operator::test_files(v).count();
    if tests > 0 {
        let label = crate::model::TEST_FILE_LABEL;
        let _ = writeln!(s, "<h2>{label} ({tests})</h2>\n<p>Harmless test files, not counted as detected.</p>\n<table>");
        for f in super::operator::test_files(v).take(LIST_HTML_MAX) {
            let more = super::operator::recognised_by_text(f);
            let _ = writeln!(s, "<tr><th>{label}</th><td><code>{}</code>{}</td></tr>", html(f["path"].as_str().unwrap_or("")), html(&more));
        }
        if tests > LIST_HTML_MAX {
            row(&mut s, "Not shown", format!("{} more", tests - LIST_HTML_MAX));
        }
        s.push_str("</table>\n");
    }

    super::baseline::section(&mut s, &v["baseline_integrity"]);
    super::cms_integrity::section(&mut s, &v["cms_integrity"]);
    super::observations::section(&mut s, &v["observations"]);
    super::php_analysis::section(&mut s, &v["php_analysis"]);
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
    let list = |k: &str| v["signatures"][k].as_array().into_iter().flatten();
    let about = |p: &Value, k: &str| {
        let reasons: Vec<&str> = p[k].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        format!("{}: {}", provider_name(p["provider"].as_str().unwrap_or_default()), reasons.join("; "))
    };
    for (label, key) in [("Not used", "not_used"), ("Not in the generation", "excluded_providers")] {
        list(key).for_each(|p| row(&mut s, label, about(p, "reasons")));
    }
    for w in list("warnings") {
        let t = |k: &str| w[k].as_str().unwrap_or_default();
        row(&mut s, "Warning", format!("{}: {}", t("provider"), t("text")));
    }
    s.push_str("</table>\n");
    let engine = html(v["build"]["engine_version"].as_str().unwrap_or("unknown"));
    let _ = writeln!(s, "<p>Scanned with iMVScan {engine}. Report only: no file was changed, moved or deleted.</p>\n</body>\n</html>");
    s
}
