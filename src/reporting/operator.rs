// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Administrator view of the canonical report: plain summary, detected files, grouping by site or directory
// Implements: ADR-021, ADR-044, ADR-043
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — summary, grouping and text rendering with tests
// =============================================================================
//! The report as a server administrator reads it: a plain summary first, then the detected files,
//! one block per file, grouped by site or directory.
//!
//! Everything here is a projection of the canonical report (its counts, coverage blocks and file
//! entries); nothing is counted again from the file system. The same functions serve the report
//! of a running scan and a persisted report, also one of an older schema. Text output is bounded
//! and always states how much it left out. Every value from outside goes through
//! `reporting::escape::field`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

use super::escape::field;
use super::{Counts, DetectionCoverage, RuleCoverage, ScanReport, ScopeCoverage};
use crate::intel::duplicates::DuplicateReport;
use crate::model::{INCOMPLETE_REASONS, RULE_METADATA_KEYS};

/// Sites or directories listed in `detection_groups` of the report.
pub const GROUPS_MAX: usize = 100;
/// Sites or directories listed in text output.
pub const GROUPS_TEXT_MAX: usize = 20;
/// Detected files shown in text output by default.
pub const FILES_TEXT_MAX: usize = 50;
/// Rules shown per file in text output.
pub const RULES_TEXT_MAX: usize = 10;
/// Scan roots shown in text output.
const ROOTS_TEXT_MAX: usize = 5;

/// What the plain summary is derived from.
#[derive(Debug, Default)]
pub struct Facts {
    pub result: String,
    pub files_scanned: u64,
    pub files_detected: u64,
    pub findings: u64,
    /// Of `findings`: matches in a normalised view of a file, not in its bytes.
    pub findings_in_views: u64,
    /// None: not recorded in the report.
    pub files_incomplete: Option<u64>,
    pub incomplete_by_reason: BTreeMap<String, u64>,
    pub excluded_by_reason: BTreeMap<String, u64>,
    pub containers_not_unpacked: u64,
    pub rules_received: u64,
    /// None: not recorded in the report.
    pub rules_not_executed: Option<u64>,
    pub interrupted: bool,
    pub state_unavailable: bool,
    /// None: the scan did not look for duplicates.
    pub duplicates: Option<DuplicateFacts>,
}

/// The result of the duplicate analysis, as far as the summary needs it.
#[derive(Debug, Default)]
pub struct DuplicateFacts {
    pub complete: bool,
    pub groups: u64,
    pub redundant_copies: u64,
    pub recoverable_bytes: u64,
    pub groups_sharing_unknown: u64,
    pub groups_unresolved: u64,
    pub objects_not_examined: u64,
}

impl DuplicateFacts {
    fn of(d: &DuplicateReport) -> Self {
        DuplicateFacts {
            complete: d.complete,
            groups: d.groups_total,
            redundant_copies: d.redundant_copies,
            recoverable_bytes: d.recoverable_bytes,
            groups_sharing_unknown: d.groups_sharing_unknown,
            groups_unresolved: d.size_groups.unresolved,
            objects_not_examined: d.objects_not_examined,
        }
    }

    fn from_report(d: &Value) -> Option<Self> {
        let n = |x: &Value| x.as_u64().unwrap_or(0);
        d.is_object().then(|| DuplicateFacts {
            complete: d["complete"] == true,
            groups: n(&d["groups_total"]),
            redundant_copies: n(&d["redundant_copies"]),
            recoverable_bytes: n(&d["recoverable_bytes"]),
            groups_sharing_unknown: n(&d["groups_sharing_unknown"]),
            groups_unresolved: n(&d["size_groups"]["unresolved"]),
            objects_not_examined: n(&d["objects_not_examined"]),
        })
    }

    fn text(&self) -> String {
        if self.groups == 0 {
            return if self.complete {
                "No identical files".into()
            } else {
                "No identical files confirmed; the analysis is incomplete".into()
            };
        }
        let mut s = format!(
            "{} of identical files with {}, {} recoverable",
            count(self.groups, "group", "groups"),
            count(self.redundant_copies, "redundant copy", "redundant copies"),
            count(self.recoverable_bytes, "byte", "bytes")
        );
        if self.groups_sharing_unknown > 0 {
            let _ = write!(s, " ({} not counted: physical sharing unknown)", count(self.groups_sharing_unknown, "group", "groups"));
        }
        if !self.complete {
            s += "; the analysis is incomplete";
        }
        s
    }
}

impl Facts {
    pub fn of(
        c: &Counts,
        result: &str,
        sc: &ScopeCoverage,
        dc: &DetectionCoverage,
        rc: &RuleCoverage,
        state_unavailable: bool,
        duplicates: Option<&DuplicateReport>,
    ) -> Self {
        Facts {
            result: result.to_string(),
            files_scanned: c.files_scanned,
            files_detected: c.files_detected,
            findings: c.findings,
            findings_in_views: 0, // set by the caller, who has the findings
            files_incomplete: Some(c.files_incomplete),
            incomplete_by_reason: c.incomplete_by_reason.clone(),
            excluded_by_reason: sc.policy_excluded_by_reason.clone(),
            containers_not_unpacked: dc.containers_not_unpacked,
            rules_received: rc.rules_received,
            rules_not_executed: Some(rc.not_executed()),
            interrupted: sc.interrupted,
            state_unavailable,
            duplicates: duplicates.map(DuplicateFacts::of),
        }
    }

    /// From a persisted report of any schema version.
    pub fn from_report(v: &Value) -> Self {
        let map = |m: &Value| -> BTreeMap<String, u64> {
            m.as_object().into_iter().flatten().filter_map(|(k, n)| Some((k.clone(), n.as_u64()?))).collect()
        };
        let c = &v["counts"];
        let n = |x: &Value| x.as_u64().unwrap_or(0);
        let incomplete_by_reason = if c["incomplete_by_reason"].is_object() {
            map(&c["incomplete_by_reason"])
        } else {
            map(&c["by_reason"]).into_iter().filter(|(k, _)| INCOMPLETE_REASONS.contains(&k.as_str())).collect()
        };
        let rc = &v["rule_coverage"];
        let not_executed = match (rc["rules_received"].as_u64(), rc["rules_active"].as_u64(), rc["rules_suppressed"].as_u64()) {
            (Some(all), Some(active), Some(suppressed)) => Some(all.saturating_sub(active.saturating_add(suppressed))),
            _ => None,
        };
        Facts {
            result: v["result"].as_str().unwrap_or("UNKNOWN").to_string(),
            files_scanned: n(&c["files_scanned"]),
            files_detected: n(&c["files_detected"]),
            findings: n(&c["findings"]),
            findings_in_views: detected(v)
                .map(|f| f["findings"].as_array().into_iter().flatten().filter(|x| x["content_view"].is_string()).count() as u64)
                .sum(),
            files_incomplete: c["files_incomplete"].as_u64(),
            incomplete_by_reason,
            excluded_by_reason: map(&v["scope_coverage"]["policy_excluded_by_reason"]),
            containers_not_unpacked: n(&v["detection_coverage"]["containers_not_unpacked"]),
            rules_received: n(&rc["rules_received"]),
            rules_not_executed: not_executed,
            interrupted: v["complete"] == false || v["interrupted"].is_object(),
            state_unavailable: v["state_unavailable"].is_object(),
            duplicates: DuplicateFacts::from_report(&v["duplicates"]),
        }
    }
}

/// The plain summary. `code` values are stable; the texts are for people and may change.
#[derive(Debug, Serialize)]
pub struct Overview {
    pub headline: String,
    pub attention: Vec<Note>,
    pub not_checked: Vec<NotChecked>,
    /// Only when the scan looked for duplicates. Identical files are not a detection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<Note>,
    pub next_steps: Vec<Note>,
}

#[derive(Debug, Serialize)]
pub struct Note {
    pub code: &'static str,
    pub text: String,
}

/// Something the scan did not check, and why.
#[derive(Debug, Serialize)]
pub struct NotChecked {
    /// A reason of the report (`counts.incomplete_by_reason`, `scope_coverage`), or
    /// `container_not_unpacked`, `rules_not_executed`, `interrupted`, `not_recorded`,
    /// `duplicates_unresolved`, `duplicates_not_examined`.
    pub code: String,
    /// `incomplete`: it makes the scan incomplete. `policy`: left out on purpose.
    /// `not_unpacked`: only the outside of the file was checked. `rules`: a gap of the rules,
    /// not of the files.
    pub kind: &'static str,
    /// Null when the number is not known.
    pub count: Option<u64>,
    pub text: String,
}

/// `1 file`, `2 files`.
fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn incomplete_text(reason: &str, n: u64) -> String {
    let files = count(n, "file", "files");
    let paths = count(n, "path", "paths");
    match reason {
        "size_limit" => format!("{files} larger than the size limit: the content rules were not applied"),
        "changed_during_scan" => format!("{files} changed while the scan was reading"),
        "permission_denied" => format!("{paths} not readable (permission denied); nothing below an unreadable directory was checked"),
        "io_error" => format!("{paths} missing or not readable (file system error)"),
        "yara_timeout" => format!("{files} stopped at the time limit per file"),
        "match_budget" => format!("{files} stopped at the work limit per file"),
        "hash_incomplete" => format!("{files} without a finished checksum: checksum rules were not applied"),
        "sparse_hole_budget" => format!("{files} with very large empty areas (sparse), stopped at the limit for them"),
        "yara_error" => format!("{files} where the rule engine reported an error"),
        "content_incomplete" => format!("{files} where the scan stopped before all content rules were applied"),
        other => format!("{files}: {other}"),
    }
}

fn excluded_text(reason: &str, n: u64) -> String {
    match reason {
        "symlink" => format!("{} not followed", count(n, "symbolic link", "symbolic links")),
        "not_regular_file" => format!("{} (device, socket or pipe) not read", count(n, "special file", "special files")),
        "other_mount" => format!("{} not entered", count(n, "other mounted file system", "other mounted file systems")),
        "pseudo_filesystem" => {
            format!("{} (such as /proc or /sys) not entered: no stored files there", count(n, "kernel file system", "kernel file systems"))
        }
        "own_rule_file" => format!("{} of this installation left out", count(n, "rule file", "rule files")),
        other => format!("{} left out by policy: {}", count(n, "object", "objects"), other),
    }
}

pub fn overview(f: &Facts) -> Overview {
    let note = |code, text: String| Note { code, text };
    let checked = count(f.files_scanned, "file", "files");
    let incomplete = f.files_incomplete.unwrap_or(0);
    let duplicates_incomplete = f.duplicates.as_ref().is_some_and(|d| !d.complete);
    let headline = match f.result.as_str() {
        "DETECTED" => format!("Suspicious content found: {} matched at least one rule.", count(f.files_detected, "file", "files")),
        "INCOMPLETE" if incomplete == 0 && !f.interrupted && duplicates_incomplete => {
            format!("No rule matched in the {checked} checked, but the duplicate analysis is incomplete.")
        }
        "INCOMPLETE" if incomplete == 0 => "The scan was stopped early. No rule matched so far; this is not a clean result.".to_string(),
        "INCOMPLETE" => {
            format!("No rule matched, but {} not fully checked. This is not a clean result.", count(incomplete, "file was", "files were"))
        }
        "COMPLETE_NO_MATCH" if f.files_scanned == 0 => "No file was checked, so there is no finding.".to_string(),
        "COMPLETE_NO_MATCH" => format!("No rule matched in the {checked} checked."),
        _ => "The result is not known.".to_string(),
    };

    let mut attention = Vec::new();
    if f.files_detected > 0 {
        attention.push(note(
            "files_detected",
            format!(
                "{} to review ({}{})",
                count(f.files_detected, "file", "files"),
                count(f.findings, "rule match", "rule matches"),
                if f.findings_in_views > 0 { format!(", {} in normalized text or html", f.findings_in_views) } else { String::new() }
            ),
        ));
    }
    if f.interrupted {
        attention.push(note("interrupted", "The scan was stopped before it reached every file".into()));
    }
    if incomplete > 0 {
        attention.push(note("files_incomplete", format!("{} not fully checked", count(incomplete, "file", "files"))));
    }
    if duplicates_incomplete {
        attention.push(note("duplicates_incomplete", "The duplicate analysis is incomplete".into()));
    }
    if f.state_unavailable {
        attention.push(note("state_unavailable", "The state database could not be used, so this scan was not recorded".into()));
    }

    let mut not_checked = Vec::new();
    let mut left_out = |code: &str, kind, n: Option<u64>, text: String| {
        not_checked.push(NotChecked { code: code.to_string(), kind, count: n, text });
    };
    if f.interrupted {
        left_out("interrupted", "incomplete", None, "Files that the scan did not reach before it was stopped (number not known)".into());
    }
    for (r, n) in f.incomplete_by_reason.iter().filter(|(_, n)| **n > 0) {
        left_out(r, "incomplete", Some(*n), incomplete_text(r, *n));
    }
    if f.files_incomplete.is_none() {
        left_out("not_recorded", "incomplete", None, "This report does not record which files were not fully checked".into());
    }
    if let Some(d) = &f.duplicates {
        if d.groups_unresolved > 0 {
            let n = d.groups_unresolved;
            let text = format!("{} that may be identical: not compared to the end", count(n, "group of files", "groups of files"));
            left_out("duplicates_unresolved", "incomplete", Some(n), text);
        }
        if d.objects_not_examined > 0 {
            let n = d.objects_not_examined;
            let text = format!("{} left out of the duplicate analysis (not readable or changed)", count(n, "object", "objects"));
            left_out("duplicates_not_examined", "incomplete", Some(n), text);
        }
    }
    for (r, n) in f.excluded_by_reason.iter().filter(|(_, n)| **n > 0) {
        left_out(r, "policy", Some(*n), excluded_text(r, *n));
    }
    if f.containers_not_unpacked > 0 {
        let n = f.containers_not_unpacked;
        let text = format!("{}: the files inside were not checked", count(n, "archive or compressed file", "archives or compressed files"));
        left_out("container_not_unpacked", "not_unpacked", Some(n), text);
    }
    match f.rules_not_executed {
        Some(0) => {}
        Some(n) => left_out(
            "rules_not_executed",
            "rules",
            Some(n),
            format!("{n} of {} could not be used by this version", count(f.rules_received, "received rule", "received rules")),
        ),
        None => left_out("not_recorded", "rules", None, "This report does not record how many rules could not be used".into()),
    }

    let mut next = Vec::new();
    let has = |r: &str| f.incomplete_by_reason.get(r).is_some_and(|n| *n > 0);
    if f.files_detected > 0 {
        next.push(note(
            "review_files",
            "Review each detected file. iMVScan only reports; it changed nothing. A match is not proof: compare the file with the \
             original of the software or with a backup before you remove it"
                .into(),
        ));
    }
    if f.state_unavailable {
        next.push(note("check_database", "Run `imvscan db check`, repair the database and scan again".into()));
    }
    if f.interrupted {
        next.push(note("scan_again", "Scan again and let the scan finish".into()));
    }
    if has("permission_denied") {
        next.push(note("check_permissions", "Scan as a user that may read the paths that were not readable".into()));
    }
    if has("io_error") {
        next.push(note("check_paths", "Check that the given paths exist and that the file system has no errors".into()));
    }
    if has("size_limit") {
        next.push(note("raise_size_limit", "To check larger files too, raise --max-body-size (needs more memory)".into()));
    }
    if has("changed_during_scan") && !f.interrupted {
        next.push(note("scan_quiet", "Scan again at a quiet time for the files that changed".into()));
    }
    if ["yara_timeout", "match_budget", "hash_incomplete", "yara_error"].iter().any(|r| has(r)) {
        next.push(note("see_coverage", "Look at the files that reached a limit: `imvscan report coverage`".into()));
    }
    if f.excluded_by_reason.get("other_mount").is_some_and(|n| *n > 0) {
        next.push(note("scan_mounts", "To check other mounted file systems too, use --cross-mounts or scan them on their own".into()));
    }
    if duplicates_incomplete && !f.interrupted {
        next.push(note(
            "duplicates_again",
            "For a complete duplicate analysis, see the cause of each unresolved file in the report and scan again with --duplicates"
                .into(),
        ));
    }
    if next.is_empty() && f.result == "COMPLETE_NO_MATCH" {
        next.push(note("none", "Nothing to do for the files that were checked".into()));
    }
    let duplicates = f.duplicates.as_ref().map(|d| note(if d.groups > 0 { "duplicates_found" } else { "duplicates_none" }, d.text()));
    Overview { headline, attention, not_checked, duplicates, next_steps: next }
}

/// Values shown next to the overview in text output.
pub struct Head<'a> {
    pub roots: Vec<&'a str>,
    pub started_at: &'a str,
    pub completed_at: &'a str,
    pub result: &'a str,
    pub exit_code: i64,
    pub files_scanned: u64,
}

impl<'a> Head<'a> {
    pub fn of(r: &'a ScanReport) -> Self {
        Head {
            roots: r.roots.iter().map(String::as_str).collect(),
            started_at: &r.started_at,
            completed_at: &r.completed_at,
            result: r.result,
            exit_code: r.exit_code.into(),
            files_scanned: r.counts.files_scanned,
        }
    }

    pub fn from_report(v: &'a Value) -> Self {
        Head {
            roots: v["roots"].as_array().into_iter().flatten().filter_map(Value::as_str).collect(),
            started_at: v["started_at"].as_str().unwrap_or("unknown"),
            completed_at: v["completed_at"].as_str().unwrap_or("unknown"),
            result: v["result"].as_str().unwrap_or("UNKNOWN"),
            exit_code: v["exit_code"].as_i64().unwrap_or(-1),
            files_scanned: v["counts"]["files_scanned"].as_u64().unwrap_or(0),
        }
    }

    /// The scan roots, bounded.
    pub fn roots_text(&self) -> String {
        let mut s = self.roots.iter().take(ROOTS_TEXT_MAX).copied().collect::<Vec<_>>().join(", ");
        if self.roots.len() > ROOTS_TEXT_MAX {
            let _ = write!(s, " and {} more", self.roots.len() - ROOTS_TEXT_MAX);
        }
        s
    }
}

/// The plain summary as text. `compared` is the comparison with the previous scan, if made.
pub fn summary_text(h: &Head<'_>, o: &Overview, compared: Option<&str>) -> String {
    let mut s = String::from("SUMMARY\n");
    let mut item = |label: &str, lines: &[String]| {
        for (i, l) in lines.iter().enumerate() {
            let _ = writeln!(s, "  {:<15} : {}", if i == 0 { label } else { "" }, field(l));
        }
    };
    item("Scanned", &[format!("{}  ({} checked)", h.roots_text(), count(h.files_scanned, "file", "files"))]);
    item("Time", &[format!("{} to {}", h.started_at, h.completed_at)]);
    item("Result", &[format!("{}  [{}, exit {}]", o.headline, h.result, h.exit_code)]);
    let list = |v: Vec<String>, none: &str| if v.is_empty() { vec![none.to_string()] } else { v };
    item("Needs attention", &list(o.attention.iter().map(|n| n.text.clone()).collect(), "nothing"));
    item("Not checked", &list(o.not_checked.iter().map(|n| n.text.clone()).collect(), "nothing was left out"));
    if let Some(d) = &o.duplicates {
        item("Duplicates", std::slice::from_ref(&d.text));
    }
    if let Some(c) = compared {
        item("Compared", &[c.to_string()]);
    }
    item("Next step", &list(o.next_steps.iter().map(|n| n.text.clone()).collect(), "see the details of the report"));
    s
}

/// A site or directory with detected files.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Group {
    /// `site` (a document root was recognised in the path) or `directory`.
    pub kind: &'static str,
    pub path: String,
    pub files: u64,
    pub findings: u64,
}

/// Detected files per site or directory, most files first. Bounded: what is left out is counted.
#[derive(Debug, Serialize)]
pub struct Groups {
    /// All sites and directories with detected files.
    pub total: u64,
    pub groups: Vec<Group>,
    pub groups_omitted: u64,
    /// Detected files in the groups that were left out.
    pub files_omitted: u64,
}

/// Directory names that hosting panels and web servers use for the document root of a site.
const DOCUMENT_ROOTS: &[&str] = &["public_html", "httpdocs", "httpsdocs", "htdocs", "wwwroot"];

/// The site a file belongs to, recognised from its path only: a usual document-root name, or a
/// directory below /var/www or /srv/www (with the vhosts and clients layouts). Otherwise its directory.
fn group_of(path: &str) -> (&'static str, &str) {
    let Some(end) = path.rfind('/') else { return ("directory", ".") };
    let dir = &path[..end];
    // End offset of each directory component, with its name.
    let mut parts: Vec<(usize, &str)> = Vec::new();
    let mut at = 0;
    for p in dir.split('/') {
        at += p.len();
        if !p.is_empty() {
            parts.push((at, p));
        }
        at += 1;
    }
    if let Some((e, _)) = parts.iter().find(|(_, p)| DOCUMENT_ROOTS.contains(p)) {
        return ("site", &dir[..*e]);
    }
    if path.starts_with('/') && parts.len() > 2 && matches!(parts[0].1, "var" | "srv") && parts[1].1 == "www" {
        let site = match parts[2].1 {
            "vhosts" => 3,
            "clients" => 4,
            _ => 2,
        };
        if let Some((e, _)) = parts.get(site) {
            return ("site", &dir[..*e]);
        }
    }
    ("directory", if dir.is_empty() { "/" } else { dir })
}

/// Group detected files, given as (path, number of findings).
pub fn groups<'a>(detected: impl Iterator<Item = (&'a str, u64)>) -> Groups {
    let mut m: BTreeMap<(&str, &'static str), (u64, u64)> = BTreeMap::new();
    for (path, findings) in detected {
        let (kind, group) = group_of(path);
        let e = m.entry((group, kind)).or_default();
        e.0 += 1;
        e.1 += findings;
    }
    let total = m.len() as u64;
    let mut v: Vec<_> = m.into_iter().collect();
    // Stable: groups of equal size stay in path order.
    v.sort_by_key(|(_, (files, _))| std::cmp::Reverse(*files));
    let files_omitted = v.iter().skip(GROUPS_MAX).map(|(_, (files, _))| files).sum();
    v.truncate(GROUPS_MAX);
    let groups: Vec<Group> =
        v.into_iter().map(|((path, kind), (files, findings))| Group { kind, path: path.to_string(), files, findings }).collect();
    Groups { total, groups_omitted: total - groups.len() as u64, files_omitted, groups }
}

/// The detected file entries of a report.
pub fn detected(v: &Value) -> impl Iterator<Item = &Value> {
    v["files"].as_array().into_iter().flatten().filter(|f| f["findings"].as_array().is_some_and(|x| !x.is_empty()))
}

/// Groups of a persisted report.
pub fn groups_of_report(v: &Value) -> Groups {
    groups(detected(v).map(|f| (f["path"].as_str().unwrap_or(""), f["findings"].as_array().map_or(0, |x| x.len() as u64))))
}

/// `N files in M sites or directories` with the largest ones; nothing for a single group.
pub fn groups_text(g: &Groups) -> String {
    let mut s = String::new();
    if g.total < 2 {
        return s;
    }
    let _ = writeln!(s, "BY SITE OR DIRECTORY ({})", g.total);
    for x in g.groups.iter().take(GROUPS_TEXT_MAX) {
        let _ = writeln!(s, "  {:>6} {:<5}  {}  ({})", x.files, if x.files == 1 { "file" } else { "files" }, field(&x.path), x.kind);
    }
    let hidden = &g.groups[g.groups.len().min(GROUPS_TEXT_MAX)..];
    let more = hidden.len() as u64 + g.groups_omitted;
    if more > 0 {
        let files = hidden.iter().map(|x| x.files).sum::<u64>() + g.files_omitted;
        let _ = writeln!(
            s,
            "  Not shown: {} with {}",
            count(more, "more site or directory", "more sites or directories"),
            count(files, "file", "files")
        );
    }
    s.push('\n');
    s
}

/// Owner of a file entry, as text (not escaped).
pub fn owner_text(f: &Value) -> String {
    let o = &f["owner"];
    match (o["uid"].as_u64(), o["gid"].as_u64()) {
        (Some(u), Some(g)) => match o["user"].as_str() {
            Some(name) => format!("{name} (uid {u}, gid {g})"),
            None => format!("uid {u}, gid {g} (no local user name)"),
        },
        _ => "not recorded".into(),
    }
}

/// Severity, confidence and score that the rule itself declares, as text (not escaped); empty if none.
pub fn rule_metadata_text(finding: &Value) -> String {
    let m = &finding["rule_metadata"];
    let v: Vec<String> = RULE_METADATA_KEYS.iter().filter_map(|k| Some(format!("{k} {}", m[k].as_str()?))).collect();
    if v.is_empty() { String::new() } else { format!("{} (as declared by the rule)", v.join(", ")) }
}

/// ` (in normalized text)` for a match in a normalised view, else nothing (not escaped).
pub fn view_text(finding: &Value) -> String {
    finding["content_view"].as_str().map(|v| format!(" (in {})", v.replace('_', " "))).unwrap_or_default()
}

/// One detected file entry: what it is, then the rules that matched.
fn file_text(s: &mut String, f: &Value) {
    let lossy = if f["path_lossy"] == true { "  (path not valid UTF-8; \\u{fffd} marks undecodable bytes)" } else { "" };
    let text = |k: &str, none: &str| field(f[k].as_str().unwrap_or(none)).to_string();
    let _ = writeln!(s, "DETECTED   : {}{lossy}", text("path", ""));
    let size = f["size"].as_u64().map_or("not recorded".to_string(), |n| count(n, "byte", "bytes"));
    let _ = writeln!(s, "  File     : {size}, owner {}, modified {}", field(&owner_text(f)), text("modified_at", "not recorded"));
    let _ = writeln!(s, "  SHA-256  : {}", text("sha256", "not computed"));
    if f["coverage"] == "PARTIAL" {
        let _ = writeln!(s, "  Note     : this file was not fully checked; other rules may match too");
    }
    let rules = f["findings"].as_array().map(Vec::as_slice).unwrap_or_default();
    for x in rules.iter().take(RULES_TEXT_MAX) {
        let v = |k: &str| field(x[k].as_str().unwrap_or("unknown")).to_string();
        let author = x["author"].as_str().map(|a| format!("  (rule author: {})", field(a))).unwrap_or_default();
        let meta = rule_metadata_text(x);
        let sep = if meta.is_empty() { "" } else { "  " };
        let _ = writeln!(
            s,
            "  Rule     : {}  [{} {}]{}{author}{sep}{}",
            v("rule_id"),
            v("provider"),
            v("engine"),
            field(&view_text(x)),
            field(&meta)
        );
    }
    if rules.len() > RULES_TEXT_MAX {
        let _ = writeln!(s, "  Not shown: {}", count((rules.len() - RULES_TEXT_MAX) as u64, "more rule", "more rules"));
    }
}

/// The detected files as text: at most `limit` (0 = all), then how many were left out and
/// where to find them (`rest`).
pub fn files_text<'a>(entries: impl Iterator<Item = &'a Value>, total: u64, limit: usize, rest: &str) -> String {
    let mut s = String::new();
    let mut shown = 0;
    for f in entries.take(if limit == 0 { usize::MAX } else { limit }) {
        if shown > 0 {
            s.push('\n');
        }
        file_text(&mut s, f);
        shown += 1;
    }
    if total > shown {
        let _ = writeln!(s, "\nNOT SHOWN  : {}; {rest}", count(total - shown, "more detected file", "more detected files"));
    }
    s
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_site_is_recognised_from_the_path_only() {
        for (path, want) in [
            ("/home/a/public_html/wp/x.php", ("site", "/home/a/public_html")),
            ("/home/a/public_html/x.php", ("site", "/home/a/public_html")),
            ("/var/www/vhosts/example.test/httpdocs/x.php", ("site", "/var/www/vhosts/example.test/httpdocs")),
            ("/var/www/vhosts/example.test/cgi/x", ("site", "/var/www/vhosts/example.test")),
            ("/var/www/clients/client1/web1/web/x.php", ("site", "/var/www/clients/client1/web1")),
            ("/var/www/html/a/b/x.php", ("site", "/var/www/html")),
            ("/srv/www/example.test/x.php", ("site", "/srv/www/example.test")),
            // A document-root name as a file name, or no more than the parent of the sites.
            ("/data/public_html", ("directory", "/data")),
            ("/var/www/x.php", ("directory", "/var/www")),
            ("/var/www/vhosts/x.php", ("directory", "/var/www/vhosts")),
            ("/var/www/clients/client1/x.php", ("directory", "/var/www/clients/client1")),
            ("/opt/my_public_html/x", ("directory", "/opt/my_public_html")),
            ("/x", ("directory", "/")),
            ("x", ("directory", ".")),
            ("", ("directory", ".")),
            ("rel/var/www/a/x", ("directory", "rel/var/www/a")),
        ] {
            assert_eq!(group_of(path), want, "{path}");
        }
    }

    #[test]
    fn groups_are_bounded_and_every_file_is_accounted_for() {
        let paths: Vec<String> =
            (0..GROUPS_MAX + 7).flat_map(|d| (0..if d == 50 { 3 } else { 1 }).map(move |i| format!("/data/d{d:03}/f{i}"))).collect();
        let g = groups(paths.iter().map(|p| (p.as_str(), 2)));
        assert_eq!((g.total, g.groups.len(), g.groups_omitted, g.files_omitted), (107, GROUPS_MAX, 7, 7));
        assert_eq!(g.groups[0], Group { kind: "directory", path: "/data/d050".into(), files: 3, findings: 6 }, "most files first");
        assert_eq!(g.groups.iter().map(|x| x.files).sum::<u64>() + g.files_omitted, paths.len() as u64);
        let t = groups_text(&g);
        assert!(t.contains("Not shown: 87 more sites or directories with 87 files"), "{t}");
        assert_eq!(groups_text(&groups([("/a/x", 1), ("/a/y", 1)].into_iter())), "", "one group says nothing new");
    }

    fn facts(result: &str) -> Facts {
        Facts { result: result.into(), files_scanned: 5, files_incomplete: Some(0), rules_not_executed: Some(0), ..Default::default() }
    }

    #[test]
    fn every_incomplete_reason_is_explained_and_never_called_clean() {
        for r in INCOMPLETE_REASONS {
            let f = Facts {
                files_incomplete: Some(1),
                files_detected: 1,
                incomplete_by_reason: BTreeMap::from([(r.to_string(), 1), ("other".into(), 0)]),
                ..facts("INCOMPLETE")
            };
            let o = overview(&f);
            assert!(o.headline.contains("not a clean result"), "{r}: {}", o.headline);
            assert_eq!(o.not_checked.len(), 1, "{r}: a reason with no file is not listed");
            assert_eq!((o.not_checked[0].code.as_str(), o.not_checked[0].kind, o.not_checked[0].count), (*r, "incomplete", Some(1)));
            assert!(!o.not_checked[0].text.contains(r), "{r}: explained in words: {}", o.not_checked[0].text);
            assert!(!o.next_steps.iter().any(|n| n.code == "none"), "{r}");
            let texts = o.next_steps.iter().map(|n| &n.text).chain(o.not_checked.iter().map(|n| &n.text));
            assert!(texts.into_iter().all(|t| !t.contains("  ")), "{r}: one line of plain text");
        }
    }

    #[test]
    fn gaps_are_named_whatever_the_result_is() {
        let codes = |o: &Overview| o.not_checked.iter().map(|n| n.code.clone()).collect::<Vec<_>>();
        let all = |result: &str| Facts {
            interrupted: true,
            state_unavailable: true,
            files_incomplete: Some(1),
            incomplete_by_reason: BTreeMap::from([("size_limit".into(), 1)]),
            excluded_by_reason: BTreeMap::from([("symlink".into(), 2), ("other_mount".into(), 1)]),
            containers_not_unpacked: 3,
            rules_received: 9,
            rules_not_executed: Some(4),
            ..facts(result)
        };
        for result in ["DETECTED", "INCOMPLETE"] {
            let o = overview(&all(result));
            let want = ["interrupted", "size_limit", "other_mount", "symlink", "container_not_unpacked", "rules_not_executed"];
            assert_eq!(codes(&o), want, "{result}");
            assert!(o.attention.iter().any(|n| n.code == "state_unavailable"), "{result}");
        }
        // A report that does not record its gaps says so.
        let o = overview(&Facts { files_incomplete: None, rules_not_executed: None, ..facts("COMPLETE_NO_MATCH") });
        assert_eq!(codes(&o), ["not_recorded", "not_recorded"]);
        // A kernel file system that was left out is named, and does not make the scan incomplete.
        let o = overview(&Facts { excluded_by_reason: BTreeMap::from([("pseudo_filesystem".into(), 2)]), ..facts("COMPLETE_NO_MATCH") });
        assert_eq!((o.not_checked[0].kind, o.attention.len(), o.next_steps[0].code), ("policy", 0, "none"));
        assert_eq!(o.not_checked[0].text, "2 kernel file systems (such as /proc or /sys) not entered: no stored files there");
        // Nothing left out, nothing found.
        let o = overview(&facts("COMPLETE_NO_MATCH"));
        assert_eq!((o.headline.as_str(), codes(&o).len(), o.attention.len()), ("No rule matched in the 5 files checked.", 0, 0));
        assert_eq!(o.next_steps[0].code, "none");
        let o = overview(&Facts { files_scanned: 0, ..facts("COMPLETE_NO_MATCH") });
        assert_eq!(o.headline, "No file was checked, so there is no finding.");
        assert_eq!(overview(&facts("anything else")).headline, "The result is not known.");
    }

    #[test]
    fn an_incomplete_duplicate_analysis_is_named_whatever_else_happened() {
        let dup = |complete| DuplicateFacts { complete, groups_unresolved: u64::from(!complete), ..Default::default() };
        let codes = |n: &[Note]| n.iter().map(|x| x.code).collect::<Vec<_>>();
        // Alone: every file was checked, and the summary does not say that the scan was stopped.
        let o = overview(&Facts { duplicates: Some(dup(false)), ..facts("INCOMPLETE") });
        assert_eq!(o.headline, "No rule matched in the 5 files checked, but the duplicate analysis is incomplete.");
        assert_eq!((codes(&o.attention), codes(&o.next_steps)), (vec!["duplicates_incomplete"], vec!["duplicates_again"]));
        assert_eq!((o.not_checked[0].code.as_str(), o.not_checked[0].count), ("duplicates_unresolved", Some(1)));
        // With a detection, a partial file or an interruption, those come first and it is still named.
        let o = overview(&Facts { duplicates: Some(dup(false)), files_detected: 1, ..facts("DETECTED") });
        assert_eq!(codes(&o.attention), ["files_detected", "duplicates_incomplete"]);
        let o = overview(&Facts { duplicates: Some(dup(false)), files_incomplete: Some(1), ..facts("INCOMPLETE") });
        assert!(o.headline.contains("1 file was not fully checked"), "{}", o.headline);
        let o = overview(&Facts { duplicates: Some(dup(false)), interrupted: true, ..facts("INCOMPLETE") });
        assert!(o.headline.contains("stopped early") && codes(&o.next_steps) == ["scan_again"], "{}", o.headline);
        // Complete: a fact, not something that needs attention. Not requested: not mentioned.
        let o = overview(&Facts { duplicates: Some(dup(true)), ..facts("COMPLETE_NO_MATCH") });
        assert_eq!((o.attention.len(), o.duplicates.unwrap().code), (0, "duplicates_none"));
        assert!(overview(&facts("COMPLETE_NO_MATCH")).duplicates.is_none());
        let d = DuplicateFacts { complete: true, groups: 2, redundant_copies: 1, groups_sharing_unknown: 1, ..Default::default() };
        let want = "2 groups of identical files with 1 redundant copy, 0 bytes recoverable (1 group not counted: physical sharing unknown)";
        assert_eq!(d.text(), want);
    }
}
