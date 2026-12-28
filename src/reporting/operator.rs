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
use super::other::{self, OtherFindings};
use super::{Counts, DetectionCoverage, RuleCoverage, ScanReport, ScopeCoverage, StatusCounts};
use crate::generation::eligibility::{NotUsed, ProviderState, provider_name};
use crate::intel::duplicates::DuplicateReport;
use crate::model::{Evidence, INCOMPLETE_REASONS, RULE_METADATA_KEYS, TEST_FILE_LABEL};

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

/// Why a scan ended by itself for want of resources, and what to do, by `interrupted.reason`.
pub fn ended_by(reason: &str) -> Option<(&'static str, &'static str)> {
    match reason {
        "pause_bound" => Some(("The server was too busy for too long, so the scan ended", "Scan again when the server has less to do")),
        "memory_abort" => Some((
            "The scan had almost reached its memory limit and ended",
            "Scan again with a higher memory limit or with fewer workers (scan.workers)",
        )),
        "disk_floor" => Some(("Too little disk space was left, so the scan ended", "Free some space and scan again")),
        _ => None,
    }
}

/// What the plain summary is derived from.
#[derive(Debug, Default)]
pub struct Facts {
    pub result: String,
    pub files_scanned: u64,
    pub files_detected: u64,
    /// None: not known, the PHP analysis did not run or the report is older than it.
    pub files_suspicious: Option<u64>,
    /// The PHP analysis was switched off for this scan.
    pub php_analysis_off: bool,
    /// EICAR test files (harmless).
    pub files_test: u64,
    pub findings: u64,
    /// Of `findings`: matches in a normalised view of a file, not in its bytes.
    pub findings_in_views: u64,
    /// Matches of rules that are not for malware.
    pub other: OtherFindings,
    /// None: not recorded in the report.
    pub files_incomplete: Option<u64>,
    /// Given paths that do not exist; each is one of `files_incomplete` (`io_error`).
    pub missing_paths: Vec<String>,
    /// Earlier scans that did not start, in one line.
    pub postponed_scans: Option<String>,
    /// FUSE file systems that were scanned with the directory above them.
    pub fuse_entered: Option<super::FuseEntered>,
    /// Files larger than the size limit, at most [`SHOWN`]; their number is in `incomplete_by_reason`.
    pub too_large: Vec<String>,
    /// Files and directories without the permission to read them, the same way.
    pub unreadable: Vec<String>,
    pub incomplete_by_reason: BTreeMap<String, u64>,
    pub excluded_by_reason: BTreeMap<String, u64>,
    pub containers_not_unpacked: u64,
    pub rules_received: u64,
    /// None: not recorded in the report.
    pub rules_not_executed: Option<u64>,
    pub interrupted: bool,
    /// The time limit of the scan interrupted it.
    pub time_limit: bool,
    /// The scan ended by itself for want of resources ([`ended_by`]).
    pub ended: Option<(&'static str, &'static str)>,
    pub state_unavailable: bool,
    /// Providers whose rules are installed and were not used.
    pub not_used: Vec<NotUsedFacts>,
    /// Provider and warning.
    pub provider_warnings: Vec<(String, String)>,
    /// Providers that are switched on and gave no rules, for whatever reason. None: not recorded.
    pub idle: Option<Vec<String>>,
    /// None: the scan did not compare web applications with a reference.
    pub cms: Option<CmsFacts>,
    /// None: no baseline took part in the scan.
    pub baseline: Option<BaselineFacts>,
    /// Files with observations about their place or name (never a detection).
    pub files_observed: u64,
    /// None: the scan did not look for duplicates.
    pub duplicates: Option<DuplicateFacts>,
}

#[derive(Debug, Default)]
pub struct NotUsedFacts {
    pub provider: String,
    pub reason: String,
    pub rules: Option<u64>,
}

impl NotUsedFacts {
    pub fn of(n: &NotUsed) -> Self {
        NotUsedFacts { provider: provider_name(&n.provider).to_string(), reason: n.reasons.join("; "), rules: n.rules_not_used }
    }

    fn from_report(v: &Value) -> Self {
        let reasons: Vec<&str> = v["reasons"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        NotUsedFacts {
            provider: provider_name(v["provider"].as_str().unwrap_or_default()).to_string(),
            reason: reasons.join("; "),
            rules: v["rules_not_used"].as_u64(),
        }
    }
}

/// The providers that are switched on and gave no rules to the scan. None: a report that does not
/// record the states of the providers.
fn idle_of_report(v: &Value) -> Option<Vec<String>> {
    let idle = |x: &&Value| x["used"] == false || x["availability"]["state"] == "no_active_rules";
    let states = v["signatures"]["provider_states"].as_array()?;
    Some(states.iter().filter(idle).filter_map(|x| Some(x["provider"].as_str()?.to_string())).collect())
}

pub fn idle_providers(states: &[ProviderState]) -> Vec<String> {
    states.iter().filter(|x| !x.used || x.availability.state == "no_active_rules").map(|x| x.provider.clone()).collect()
}

/// The comparison of web applications with a reference, as far as the summary needs it.
#[derive(Debug, Default)]
pub struct CmsFacts {
    pub complete: bool,
    /// Applications.
    pub found: u64,
    pub modified: u64,
    pub unverifiable: u64,
    /// WordPress plugins and themes.
    pub packages_modified: u64,
    pub packages_unverifiable: u64,
    /// PHP files that no reference covers.
    pub outside: u64,
}

impl CmsFacts {
    pub fn of(r: &crate::intel::cms::Report) -> Self {
        CmsFacts {
            complete: r.complete,
            found: r.applications_found,
            modified: r.applications_modified,
            unverifiable: r.applications_unverifiable,
            packages_modified: r.packages_modified,
            packages_unverifiable: r.packages_unverifiable,
            outside: r.unassigned_php_files,
        }
    }

    fn from_report(v: &Value) -> Option<Self> {
        let n = |k: &str| v[k].as_u64().unwrap_or(0);
        v.is_object().then(|| CmsFacts {
            complete: v["complete"] == true,
            found: n("applications_found"),
            modified: n("applications_modified"),
            unverifiable: n("applications_unverifiable"),
            packages_modified: n("packages_modified"),
            packages_unverifiable: n("packages_unverifiable"),
            outside: n("unassigned_php_files"),
        })
    }

    /// Applications, plugins and themes in words, without those that are 0.
    fn both(applications: u64, packages: u64) -> String {
        let of = [(applications, "application", "applications"), (packages, "plugin or theme", "plugins and themes")];
        of.into_iter().filter(|(n, ..)| *n > 0).map(|(n, one, many)| count(n, one, many)).collect::<Vec<_>>().join(" and ")
    }

    /// Changed, missing or unexpected files: no detection, but no scan with this ends with "nothing".
    fn differs(&self) -> Option<String> {
        (self.modified + self.packages_modified > 0).then(|| {
            let what = Self::both(self.modified, self.packages_modified);
            format!("CMS integrity: {what} with changed, missing or unexpected files (no detection)")
        })
    }

    /// Something could not be compared, so nothing is known about it.
    fn gap(&self) -> Option<String> {
        let open = Self::both(self.unverifiable, self.packages_unverifiable);
        match (self.complete, open.is_empty()) {
            (true, true) => None,
            (_, true) => Some("CMS integrity: the comparison is incomplete".into()),
            (_, false) => Some(format!("CMS integrity: {open} could not be compared, or not completely")),
        }
    }

    /// The state of the statement and its text. The numbers are those of the comparison; what the scan
    /// says about the files is another statement.
    fn statement(&self) -> (&'static str, String) {
        let (applications, packages) = (("application", "applications"), ("plugin or theme", "plugins and themes"));
        let numbers: Vec<String> = [
            (self.modified, applications, " MODIFIED"),
            (self.packages_modified, packages, " MODIFIED"),
            (self.unverifiable, applications, " UNVERIFIABLE"),
            (self.packages_unverifiable, packages, " UNVERIFIABLE"),
            (self.outside, ("PHP file", "PHP files"), " outside the comparison"),
        ]
        .into_iter()
        .filter(|(n, ..)| *n > 0)
        .map(|(n, (one, many), what)| format!("{}{what}", count(n, one, many)))
        .collect();
        let numbers = numbers.join("; ");
        if self.modified + self.packages_modified > 0 {
            let more = if self.complete { "" } else { "; the comparison is incomplete" };
            ("modified", format!("{numbers}{more}"))
        } else if !self.complete {
            ("incomplete", if numbers.is_empty() { "the comparison is incomplete".into() } else { format!("incomplete: {numbers}") })
        } else if self.found == 0 {
            ("no_application", "no application found".into())
        } else {
            let more = if numbers.is_empty() { numbers } else { format!("; {numbers}") };
            ("verified", format!("{} VERIFIED, equal to the named reference{more}", count(self.found, "application", "applications")))
        }
    }
}

/// The local baseline of the scan, as far as the summary needs it.
#[derive(Debug, Default)]
pub struct BaselineFacts {
    pub action: String,
    pub name: String,
    pub created_at: String,
    pub entries: u64,
    pub complete: bool,
    pub verified: u64,
    pub modified: u64,
    pub unexpected: u64,
    pub missing: u64,
    pub unverifiable: u64,
    pub not_reached: u64,
}

impl BaselineFacts {
    pub fn of(r: &crate::intel::baseline::Report) -> Self {
        BaselineFacts {
            action: r.action.into(),
            name: r.name.clone(),
            created_at: r.created_at.clone().unwrap_or_default(),
            entries: r.entries,
            complete: r.complete,
            verified: r.verified,
            modified: r.modified,
            unexpected: r.unexpected,
            missing: r.missing,
            unverifiable: r.unverifiable,
            not_reached: r.not_reached,
        }
    }

    fn from_report(v: &Value) -> Option<Self> {
        let n = |k: &str| v[k].as_u64().unwrap_or(0);
        let t = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        v.is_object().then(|| BaselineFacts {
            action: t("action"),
            name: t("name"),
            created_at: t("created_at"),
            entries: n("entries"),
            complete: v["complete"] == true,
            verified: n("verified"),
            modified: n("modified"),
            unexpected: n("unexpected"),
            missing: n("missing"),
            unverifiable: n("unverifiable"),
            not_reached: n("not_reached"),
        })
    }

    fn differences(&self) -> u64 {
        self.modified + self.unexpected + self.missing
    }

    /// A comparison that could not say something about every object.
    fn incomplete(&self) -> bool {
        self.action == "compared" && !self.complete
    }

    /// The state of the statement and its text.
    fn statement(&self) -> (&'static str, String) {
        let baseline = format!("{} of {}", self.name, self.created_at);
        match self.action.as_str() {
            "created" => {
                let n = count(self.entries, "object", "objects");
                return ("created", format!("{baseline} made with {n}; it shows the state of this time and is no proof that it is good"));
            }
            "compared" => {}
            _ => return ("not_created", format!("{} was not made", self.name)),
        }
        let numbers: Vec<String> = [
            (self.modified, "MODIFIED"),
            (self.unexpected, "UNEXPECTED"),
            (self.missing, "MISSING"),
            (self.unverifiable, "UNVERIFIABLE"),
            (self.not_reached, "not reached"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        let numbers = numbers.join("; ");
        if self.differences() > 0 {
            let n = count(self.differences(), "object differs", "objects differ");
            let more = if self.complete { "" } else { "; the comparison is incomplete" };
            ("modified", format!("{n} from {baseline} ({numbers}){more}"))
        } else if !self.complete {
            ("incomplete", format!("the comparison with {baseline} is incomplete ({numbers})"))
        } else {
            ("verified", format!("{} VERIFIED, equal to {baseline}", count(self.verified, "object", "objects")))
        }
    }
}

/// The names of the providers in `v`, for a sentence.
fn names(v: &[NotUsedFacts]) -> String {
    v.iter().map(|n| n.provider.as_str()).collect::<Vec<_>>().join(", ")
}

/// Why a scan that read every file to its end is incomplete.
pub fn missing_analysis(v: &Value) -> String {
    let not_used: Vec<NotUsedFacts> = v["signatures"]["not_used"].as_array().into_iter().flatten().map(NotUsedFacts::from_report).collect();
    let baseline = v["baseline_integrity"]["complete"] == false;
    let duplicates = v["duplicates"]["complete"] == false || (not_used.is_empty() && !baseline);
    let mut s: Vec<String> = duplicates.then(|| "the duplicate analysis is incomplete".to_string()).into_iter().collect();
    if baseline {
        s.push("the comparison with the baseline is incomplete".into());
    }
    if !not_used.is_empty() {
        s.push(format!("rules of {} were not used", names(&not_used)));
    }
    s.join(" and ")
}

/// The result of the duplicate analysis, as far as the summary needs it.
#[derive(Debug, Default)]
pub struct DuplicateFacts {
    pub complete: bool,
    pub groups: u64,
    pub redundant_copies: u64,
    pub recoverable_bytes: u64,
    pub groups_sharing_unknown: u64,
    pub groups_in_several_sites: u64,
    pub groups_to_review: u64,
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
            groups_in_several_sites: d.groups_in_several_sites,
            groups_to_review: d.groups_to_review,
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
            groups_in_several_sites: n(&d["groups_in_several_sites"]),
            groups_to_review: n(&d["groups_to_review"]),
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
        if self.groups_in_several_sites > 0 {
            let _ = write!(s, "; {} in more than one site", count(self.groups_in_several_sites, "group", "groups"));
        }
        if self.groups_to_review > 0 {
            let _ = write!(s, "; {} with a detected or suspicious copy", count(self.groups_to_review, "group", "groups"));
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
            files_suspicious: c.files_suspicious,
            php_analysis_off: c.files_suspicious.is_none(),
            files_test: c.files_test,
            findings: c.findings,
            findings_in_views: 0, // set by the caller, who has the findings
            other: c.other_findings.clone(),
            files_incomplete: Some(c.files_incomplete),
            postponed_scans: None,
            fuse_entered: None,
            missing_paths: Vec::new(), // these three are set by the caller, who has the paths
            too_large: Vec::new(),
            unreadable: Vec::new(),
            incomplete_by_reason: c.incomplete_by_reason.clone(),
            excluded_by_reason: sc.policy_excluded_by_reason.clone(),
            containers_not_unpacked: dc.containers_not_unpacked,
            rules_received: rc.rules_received,
            rules_not_executed: Some(rc.not_executed()),
            interrupted: sc.interrupted,
            time_limit: false,
            ended: None,
            state_unavailable,
            baseline: None,
            not_used: Vec::new(), // these four are set by the caller, who has what they are about
            provider_warnings: Vec::new(),
            idle: None,
            cms: None,
            files_observed: 0, // set by the caller, who has the observations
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
            files_suspicious: c["files_suspicious"].as_u64(),
            php_analysis_off: v["options"]["php_analysis"] == false,
            files_test: n(&c["files_test"]),
            findings: n(&c["findings"]),
            other: OtherFindings::from_report(v).unwrap_or_default(),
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
            time_limit: v["interrupted"]["reason"] == "deadline",
            ended: v["interrupted"]["reason"].as_str().and_then(ended_by),
            state_unavailable: v["state_unavailable"].is_object(),
            not_used: v["signatures"]["not_used"].as_array().into_iter().flatten().map(NotUsedFacts::from_report).collect(),
            provider_warnings: v["signatures"]["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|w| Some((w["provider"].as_str()?.to_string(), w["text"].as_str()?.to_string())))
                .collect(),
            idle: idle_of_report(v),
            cms: CmsFacts::from_report(&v["cms_integrity"]),
            baseline: BaselineFacts::from_report(&v["baseline_integrity"]),
            files_observed: n(&v["observations"]["files_observed"]),
            postponed_scans: serde_json::from_value(v["postponed_scans"].clone()).ok().map(|o: crate::state::postponed::Open| o.text()),
            fuse_entered: serde_json::from_value(v["fuse_entered"].clone()).ok(),
            missing_paths: v["missing_paths"].as_array().into_iter().flatten().filter_map(|p| p.as_str().map(str::to_string)).collect(),
            too_large: paths_with(v, "size_limit"),
            unreadable: paths_with(v, "permission_denied"),
            duplicates: DuplicateFacts::from_report(&v["duplicates"]),
        }
    }
}

/// The first paths of a report with this reason.
fn paths_with(v: &Value, reason: &str) -> Vec<String> {
    let has = |f: &&Value| f["reasons"].as_array().is_some_and(|r| r.iter().any(|x| x == reason));
    let files = v["files"].as_array().into_iter().flatten().filter(has);
    files.filter_map(|f| f["path"].as_str().map(str::to_string)).take(SHOWN).collect()
}

/// The plain summary. `code` values are stable; the texts are for people and may change.
#[derive(Debug, Serialize)]
pub struct Overview {
    pub headline: String,
    /// Five independent statements, always all of them and in this order, and a sixth if a local baseline took part.
    pub statements: Vec<Statement>,
    pub attention: Vec<Note>,
    pub not_checked: Vec<NotChecked>,
    /// Only when the scan looked for duplicates. Identical files are not a detection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<Note>,
    pub next_steps: Vec<Note>,
}

/// One of the things that a report says about a scan. None is derived from another: a scan
/// can reach every file, find nothing, and still lack the rules of a provider.
#[derive(Debug, Serialize)]
pub struct Statement {
    /// `scan_completion`, `detection_result`, `detection_coverage`, `cms_integrity`,
    /// `provider_availability` or `baseline_integrity`.
    pub code: &'static str,
    pub state: &'static str,
    pub text: String,
}

/// The states that each statement can have.
pub const STATEMENTS: [(&str, &[&str]); 6] = [
    ("scan_completion", &["complete", "stopped"]),
    ("detection_result", &["no_match", "test_file", "suspicious", "detected"]),
    ("detection_coverage", &["full", "limited", "incomplete", "not_recorded"]),
    ("cms_integrity", &["not_requested", "incomplete", "no_application", "verified", "modified"]),
    ("provider_availability", &["complete", "limited", "incomplete", "not_recorded"]),
    ("baseline_integrity", &["created", "not_created", "verified", "modified", "incomplete"]),
];

fn statements(f: &Facts) -> Vec<Statement> {
    let say = |code, state, text: String| Statement { code, state, text };
    let completion = if f.interrupted {
        say("scan_completion", "stopped", "Scan completion: stopped before every file was reached".into())
    } else {
        say("scan_completion", "complete", "Scan completion: complete".into())
    };
    // A suspicious file is never told as "no rule matched" alone, and never added to the detected ones.
    let suspicious = f.files_suspicious.unwrap_or(0);
    let result = if f.files_detected > 0 {
        let more = if suspicious > 0 { format!("; {suspicious} more suspicious") } else { String::new() };
        say("detection_result", "detected", format!("Detection result: {} matched a rule{more}", count(f.files_detected, "file", "files")))
    } else if suspicious > 0 {
        let n = count(suspicious, "file is suspicious", "files are suspicious");
        say("detection_result", "suspicious", format!("Detection result: {n} (PHP analysis), none is detected"))
    } else {
        let off = if f.files_suspicious.is_none() { "; suspicious files not known (no PHP analysis)" } else { "" };
        if f.files_test > 0 {
            let n = count(f.files_test, "test file", "test files");
            let besides = other::beside_a_test_file(Some(f.other.files));
            say("detection_result", "test_file", format!("Detection result: {n} ({TEST_FILE_LABEL}), harmless; {besides}{off}"))
        } else {
            let none = if f.other.files > 0 { format!("no malware match; {}", f.other.files_text()) } else { "no rule matched".into() };
            say("detection_result", "no_match", format!("Detection result: {none}{off}"))
        }
    };

    // Those that may not be used are named on their own.
    let named = |p: &&String| f.not_used.iter().any(|n| n.provider == **p);
    let idle: Vec<&str> = f.idle.iter().flatten().filter(|p| !named(p)).map(String::as_str).collect();
    let mut missing = Vec::new();
    if f.interrupted {
        missing.push("files that were not reached".to_string());
    }
    let wrong_paths = f.missing_paths.len() as u64;
    if let Some(n) = f.files_incomplete.map(|n| n.saturating_sub(wrong_paths)).filter(|n| *n > 0) {
        missing.push(format!("{} not fully checked", count(n, "file", "files")));
    }
    if wrong_paths > 0 {
        missing.push(format!("{} missing", count(wrong_paths, "given path", "given paths")));
    }
    if !f.not_used.is_empty() {
        missing.push(format!("rules of {} not used", names(&f.not_used)));
    }
    let mut limits = Vec::new();
    if f.containers_not_unpacked > 0 {
        limits.push(format!("{} not unpacked", count(f.containers_not_unpacked, "container", "containers")));
    }
    if let Some(n) = f.rules_not_executed.filter(|n| *n > 0) {
        limits.push(format!("{} not usable by this version", count(n, "rule", "rules")));
    }
    if !idle.is_empty() {
        limits.push(format!("no rules of {}", idle.join(", ")));
    }
    let coverage = if !missing.is_empty() {
        missing.extend(limits);
        say("detection_coverage", "incomplete", format!("Detection coverage: incomplete ({})", missing.join("; ")))
    } else if f.files_incomplete.is_none() || f.rules_not_executed.is_none() || f.idle.is_none() {
        say("detection_coverage", "not_recorded", "Detection coverage: not recorded in this report".into())
    } else if !limits.is_empty() {
        say("detection_coverage", "limited", format!("Detection coverage: limited ({})", limits.join("; ")))
    } else if f.files_scanned == 0 {
        say("detection_coverage", "full", "Detection coverage: no file was checked".into())
    } else {
        say("detection_coverage", "full", "Detection coverage: the stored bytes of every file, with all rules".into())
    };

    let (state, text) = f.cms.as_ref().map_or_else(|| ("not_requested", "not checked (not requested)".into()), CmsFacts::statement);
    let integrity = say("cms_integrity", state, format!("CMS integrity: {text}"));

    let availability = if !f.not_used.is_empty() {
        let also = if idle.is_empty() { String::new() } else { format!("; no rules of {}", idle.join(", ")) };
        say("provider_availability", "incomplete", format!("Provider availability: {} not used{also}", names(&f.not_used)))
    } else if !idle.is_empty() {
        say("provider_availability", "limited", format!("Provider availability: no rules of {}", idle.join(", ")))
    } else if f.idle.is_none() {
        say("provider_availability", "not_recorded", "Provider availability: not recorded in this report".into())
    } else {
        say("provider_availability", "complete", "Provider availability: no provider is missing".into())
    };
    let mut v = vec![completion, result, coverage, integrity, availability];
    if let Some(b) = &f.baseline {
        let (state, text) = b.statement();
        v.push(say("baseline_integrity", state, format!("Baseline integrity: {text}")));
    }
    v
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
    /// `duplicates_unresolved`, `duplicates_not_examined`, `php_analysis_not_run`, `provider_not_used`, `path_missing`,
    /// `baseline_unverifiable`.
    pub code: String,
    /// `incomplete`: it makes the scan incomplete. `policy`: left out on purpose.
    /// `not_unpacked`: only the outside of the file was checked. `rules`: a gap of the rules,
    /// not of the files. `analysis`: a whole check that did not run.
    pub kind: &'static str,
    /// Null when the number is not known.
    pub count: Option<u64>,
    pub text: String,
}

/// `1 file`, `2 files`.
fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// So many paths are named in one text.
pub const SHOWN: usize = 5;

/// Names the first paths of `n`.
pub fn some_paths(paths: &[String], n: u64) -> String {
    first_paths(&paths[..paths.len().min(SHOWN)], n)
}

fn first_paths(shown: &[String], n: u64) -> String {
    let mut s = shown.join(", ");
    let more = n.saturating_sub(shown.len() as u64);
    if more > 0 {
        let _ = write!(s, " and {more} more");
    }
    s
}

pub fn missing_paths_text(paths: &[String]) -> String {
    let what = if paths.len() == 1 { "this path does not exist: " } else { "these paths do not exist: " };
    what.to_string() + &some_paths(paths, paths.len() as u64)
}

fn incomplete_text(reason: &str, n: u64) -> String {
    let files = count(n, "file", "files");
    let paths = count(n, "path", "paths");
    match reason {
        "size_limit" => format!("{files} larger than the size limit: the content rules were not applied"),
        "changed_during_scan" => format!("{files} changed while the scan was reading"),
        "permission_denied" => format!("{paths} not readable (permission denied); nothing below an unreadable directory was checked"),
        "io_error" => format!("{paths} gone or not readable (file system error)"),
        "yara_timeout" => format!("{files} stopped at the time limit per file"),
        "match_budget" => format!("{files} stopped at the work limit per file"),
        "hash_incomplete" => format!("{files} without a finished checksum: checksum rules were not applied"),
        "deadline_reached" => format!("{files} cut off by the time limit of the scan"),
        "stalled_timeout" => format!("{files} stopped at the processing time limit per file"),
        "adapter_budget" => format!("{files} stopped at a resource limit"),
        "sparse_hole_budget" => format!("{files} with very large empty areas (sparse), stopped at the limit for them"),
        "yara_error" => format!("{files} where the rule engine reported an error"),
        "content_incomplete" => format!("{files} where the scan stopped before all content rules were applied"),
        "php_analysis_incomplete" => format!("{files} with PHP code that was not analysed to its end"),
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
        "network_filesystem" => {
            format!("{} (such as NFS or SMB) not entered", count(n, "network file system", "network file systems"))
        }
        "own_rule_file" => format!("{} of this installation left out", count(n, "rule file", "rule files")),
        other => format!("{} left out by policy: {}", count(n, "object", "objects"), other),
    }
}

/// Said where files or rules are missing in a result without a finding.
pub const HARMLESS: &str = "This does not mean that the files are harmless.";

pub fn overview(f: &Facts) -> Overview {
    let note = |code, text: String| Note { code, text };
    let checked = count(f.files_scanned, "file", "files");
    // A path that does not exist is named as such and not counted as a file that was not fully checked.
    let missing = f.missing_paths.len() as u64;
    let incomplete = f.files_incomplete.unwrap_or(0).saturating_sub(missing);
    let missing_text = (missing > 0).then(|| {
        let t = missing_paths_text(&f.missing_paths);
        t[..1].to_uppercase() + &t[1..]
    });
    let duplicates_incomplete = f.duplicates.as_ref().is_some_and(|d| !d.complete);
    let baseline_incomplete = f.baseline.as_ref().is_some_and(BaselineFacts::incomplete);
    let analyses: Vec<&str> = [
        (duplicates_incomplete, "the duplicate analysis is incomplete"),
        (baseline_incomplete, "the comparison with the baseline is incomplete"),
    ]
    .into_iter()
    .filter_map(|(x, text)| x.then_some(text))
    .collect();
    let analyses = analyses.join(" and ");
    let suspicious = f.files_suspicious.unwrap_or(0);
    // Said where nothing for malware matched, so that no sentence claims that no rule matched at all.
    let no_rule = if f.other.files > 0 { "No malware rule matched" } else { "No rule matched" };
    let headline = match f.result.as_str() {
        "COMPLETE_NO_MATCH" | "INCOMPLETE" if f.other.files > 0 => {
            let mut s = vec![other::first_words(f.other.files).unwrap_or_default()];
            if f.interrupted {
                s.push("The scan was stopped early.".into());
            }
            if let Some(t) = &missing_text {
                s.push(format!("{t}."));
            }
            if incomplete > 0 {
                s.push(format!("{} not fully checked.", count(incomplete, "file was", "files were")));
            }
            if !f.not_used.is_empty() {
                s.push(format!("Rules of {} were not used.", names(&f.not_used)));
            }
            if duplicates_incomplete {
                s.push("The duplicate analysis is incomplete.".into());
            }
            if f.result == "INCOMPLETE" {
                s.push(HARMLESS.into());
            }
            s.join(" ")
        }
        "DETECTED" if suspicious > 0 => format!(
            "Rules matched in {}. The PHP analysis found suspicious code in {} more.",
            count(f.files_detected, "file", "files"),
            count(suspicious, "file", "files")
        ),
        "DETECTED" => format!("Rules matched in {}.", count(f.files_detected, "file", "files")),
        "SUSPICIOUS" => {
            let partly = if incomplete > 0 || missing > 0 || f.interrupted { " Not every file was fully checked." } else { "" };
            format!("{no_rule}, but the PHP analysis found suspicious code in {}.{partly}", count(suspicious, "file", "files"))
        }
        "INCOMPLETE" if incomplete == 0 && missing == 0 && !f.interrupted && !f.not_used.is_empty() => format!(
            "No rule matched in the {checked} checked, but rules of {} were not used{}. {HARMLESS}",
            names(&f.not_used),
            if analyses.is_empty() { String::new() } else { format!(" and {analyses}") }
        ),
        "TEST_FILE" => {
            let partly = if incomplete > 0 || missing > 0 || f.interrupted { " Not every file was fully checked." } else { "" };
            let more = if f.other.files > 0 { format!(" {}, please review.", f.other.files_text()) } else { String::new() };
            format!(
                "{TEST_FILE_LABEL}: {} found, harmless. {no_rule} anything else.{more} The exit code is 1 to test your alarms.{partly}",
                count(f.files_test, "test file", "test files")
            )
        }
        "INCOMPLETE" if incomplete == 0 && missing > 0 && !f.interrupted => {
            let paths = missing_paths_text(&f.missing_paths);
            format!("No rule matched in the {checked} checked, but {paths}. {HARMLESS}")
        }
        "INCOMPLETE" if incomplete == 0 && !f.interrupted && !analyses.is_empty() => {
            format!("No rule matched in the {checked} checked, but {analyses}.")
        }
        "INCOMPLETE" if incomplete == 0 => format!("The scan was stopped early. No rule matched so far. {HARMLESS}"),
        "INCOMPLETE" => {
            format!("No rule matched, but {} not fully checked. {HARMLESS}", count(incomplete, "file was", "files were"))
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
                "{} detected ({}{})",
                count(f.files_detected, "file", "files"),
                count(f.findings, "rule match", "rule matches"),
                if f.findings_in_views > 0 { format!(", {} in normalized text or html", f.findings_in_views) } else { String::new() }
            ),
        ));
    }
    if f.files_test > 0 {
        let text = format!("{} ({TEST_FILE_LABEL}), harmless and not counted as detected", count(f.files_test, "test file", "test files"));
        attention.push(note("test_files", text));
    }
    if suspicious > 0 {
        let text = format!("{} suspicious ({})", count(suspicious, "file", "files"), no_rule.to_lowercase());
        attention.push(note("files_suspicious", text));
    }
    if f.other.files > 0 {
        attention.push(note("other_findings", format!("{}, not malware ({})", f.other.files_text(), f.other.classes_text())));
    }
    if f.interrupted {
        let by = match (f.time_limit, f.ended) {
            (true, _) => "The scan reached its time limit",
            (_, Some((why, _))) => why,
            _ => "The scan was stopped",
        };
        attention.push(note("interrupted", format!("{by} before it reached every file")));
    }
    if let Some(t) = &missing_text {
        attention.push(note("path_missing", t.clone()));
    }
    if let Some(t) = &f.postponed_scans {
        attention.push(note("scans_postponed", format!("Before this scan: {t}")));
    }
    if let Some(e) = &f.fuse_entered {
        let what = count(e.file_systems, "FUSE file system was", "FUSE file systems were");
        let paths = first_paths(&e.paths, e.file_systems);
        attention
            .push(note("fuse_entered", format!("{what} scanned; the program cannot know if the files lie on another machine: {paths}")));
    }
    if f.result == "COMPLETE_NO_MATCH" && f.files_scanned == 0 {
        attention.push(note("no_file_checked", "No file was checked".into()));
    }
    if incomplete > 0 {
        attention.push(note("files_incomplete", format!("{} not fully checked", count(incomplete, "file", "files"))));
    }
    if duplicates_incomplete {
        attention.push(note("duplicates_incomplete", "The duplicate analysis is incomplete".into()));
    }
    if let Some(b) = &f.baseline {
        if b.differences() > 0 {
            let n = count(b.differences(), "object differs", "objects differ");
            attention.push(note("baseline_differs", format!("{n} from the baseline {} (no detection)", b.name)));
        }
        if b.incomplete() {
            attention.push(note("baseline_incomplete", "The comparison with the baseline is incomplete".into()));
        }
        if b.action == "not_created" {
            attention.push(note("baseline_not_created", format!("The baseline {} was not made", b.name)));
        }
    }
    if let Some(c) = &f.cms {
        attention.extend(c.differs().map(|t| note("cms_differs", t)));
        attention.extend(c.gap().map(|t| note("cms_incomplete", t)));
    }
    for n in &f.not_used {
        attention.push(note("provider_not_used", format!("The rules of provider {} were not used: {}", n.provider, n.reason)));
    }
    for (provider, text) in &f.provider_warnings {
        attention.push(note("provider_warning", format!("Provider {provider}: {text}")));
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
    if let Some(t) = missing_text {
        left_out("path_missing", "incomplete", Some(missing), t);
    }
    let others = |r: &str, n: u64| if r == "io_error" { n.saturating_sub(missing) } else { n };
    for (r, n) in f.incomplete_by_reason.iter().map(|(r, n)| (r, others(r, *n))).filter(|(_, n)| *n > 0) {
        let mut text = incomplete_text(r, n);
        // An older report may not name them.
        match r.as_str() {
            "size_limit" if !f.too_large.is_empty() => {
                let _ = write!(text, ": {}", some_paths(&f.too_large, n));
            }
            "permission_denied" if !f.unreadable.is_empty() => {
                let _ = write!(text, ": {}", some_paths(&f.unreadable, n));
            }
            "size_limit" | "permission_denied" => text += ". Show them: `imvscan report coverage`",
            _ => {}
        }
        left_out(r, "incomplete", Some(n), text);
    }
    if f.files_incomplete.is_none() {
        left_out("not_recorded", "incomplete", None, "This report does not record which files were not fully checked".into());
    }
    for n in &f.not_used {
        let rules = n.rules.map_or("The rules".to_string(), |r| count(r, "rule", "rules"));
        left_out("provider_not_used", "incomplete", n.rules, format!("{rules} of provider {}: not applied to any file", n.provider));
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
    if let Some(n) = f.baseline.as_ref().filter(|b| b.incomplete()).map(|b| b.unverifiable + b.not_reached).filter(|n| *n > 0) {
        let text = format!("{} not compared with the baseline", count(n, "object", "objects"));
        left_out("baseline_unverifiable", "incomplete", Some(n), text);
    }
    if f.files_suspicious.is_none() {
        let text = if f.php_analysis_off {
            "Suspicious PHP code: the PHP analysis was switched off (--no-php-analysis)"
        } else {
            "Suspicious PHP code: this report was made without the PHP analysis"
        };
        left_out("php_analysis_not_run", "analysis", None, text.into());
    }
    for (r, n) in f.excluded_by_reason.iter().filter(|(_, n)| **n > 0) {
        left_out(r, "policy", Some(*n), excluded_text(r, *n));
    }
    if f.containers_not_unpacked > 0 {
        let n = f.containers_not_unpacked;
        let text = format!(
            "{}: what is packed inside was not checked",
            count(n, "archive, compressed file, document or font", "archives, compressed files, documents or fonts")
        );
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
    if f.files_test > 0 {
        next.push(note("remove_test_file", "Remove the test file when your test is finished".into()));
    }
    if suspicious > 0 {
        next.push(note(
            "review_suspicious",
            "Look at the named lines of each suspicious file. No rule knows this code, but it runs data from outside or hidden data. \
             Legitimate software can do that too: compare the file with the original of the software or with a backup"
                .into(),
        ));
    }
    if f.other.files > 0 {
        next.push(note(
            "review_other_findings",
            "Look at the other findings: decide whether you want such programs, update a vulnerable version. No rule for malware matched \
             there, but this does not prove that a file is harmless"
                .into(),
        ));
    }
    if !f.not_used.is_empty() {
        next.push(note(
            "check_providers",
            format!(
                "Rules of {}: complete or renew the authorization in feeds.d, or set `enabled = false` there to go on without them. \
                 Then run `imvscan signatures compile` and scan again",
                names(&f.not_used)
            ),
        ));
    }
    if f.state_unavailable {
        next.push(note("check_database", "Run `imvscan db check`, repair the database and scan again".into()));
    }
    if f.interrupted && f.time_limit {
        let text = "Scan again with a higher time limit (--max-duration, scan.max_duration_s) or scan fewer paths at a time";
        next.push(note("raise_time_limit", text.into()));
    } else if f.interrupted {
        next.push(note("scan_again", f.ended.map_or("Scan again and let the scan finish", |(_, next)| next).into()));
    }
    if has("permission_denied") {
        next.push(note(
            "check_permissions",
            "Scan as a user that may read the paths that were not readable; often that is root, for example with sudo".into(),
        ));
    }
    if missing > 0 {
        next.push(note("correct_paths", "Correct the path on the command line or in scan.roots, and scan again".into()));
    }
    if f.incomplete_by_reason.get("io_error").is_some_and(|n| *n > missing) {
        next.push(note("check_paths", "Check that the paths still exist and that the file system has no errors".into()));
    }
    if has("size_limit") {
        next.push(note(
            "raise_size_limit",
            "To check larger files too, raise --max-body-size or scan.max_body_size (in bytes: 67108864 is 64 MiB; needs more memory)"
                .into(),
        ));
    }
    if has("changed_during_scan") && !f.interrupted {
        next.push(note("scan_quiet", "Scan again at a quiet time for the files that changed".into()));
    }
    if ["yara_timeout", "match_budget", "hash_incomplete", "yara_error", "php_analysis_incomplete"].iter().any(|r| has(r)) {
        next.push(note("see_coverage", "Look at the files that reached a limit: `imvscan report coverage`".into()));
    }
    if f.excluded_by_reason.get("other_mount").is_some_and(|n| *n > 0) {
        next.push(note("scan_mounts", "To check other mounted file systems too, use --cross-mounts or scan them on their own".into()));
    }
    if f.excluded_by_reason.get("network_filesystem").is_some_and(|n| *n > 0) {
        let text = "To check a network file system too, name its directory: imvscan scan DIRECTORY. `imvscan report coverage` lists them";
        next.push(note("scan_network", text.into()));
    }
    if duplicates_incomplete && !f.interrupted {
        next.push(note(
            "duplicates_again",
            "For a complete duplicate analysis, see the cause of each unresolved file in the report and scan again with --duplicates"
                .into(),
        ));
    }
    if f.baseline.as_ref().is_some_and(|b| b.differences() > 0) {
        next.push(note(
            "review_baseline",
            "Look at the differences from the baseline: updates and normal work cause them too. It is not adapted automatically; if you \
             know every difference, make a new one with another name"
                .into(),
        ));
    }
    if f.cms.as_ref().is_some_and(|c| c.differs().is_some()) {
        next.push(note(
            "review_cms",
            "Look at the files that differ from the release of the application, under CMS integrity in this report. An update that was not \
             finished or a change of your own can be the cause, an attacker too: compare each file with the original"
                .into(),
        ));
    }
    if f.cms.as_ref().is_some_and(|c| c.gap().is_some()) {
        next.push(note(
            "complete_cms",
            "Nothing is known about what could not be compared. The report says why, under CMS integrity. If a reference is missing, give \
             the official release of the same version with --cms-reference, for plugins and themes with --cms-store"
                .into(),
        ));
    }
    if f.files_observed > 0 {
        let (n, text) = (count(f.files_observed, "file", "files"), "in an unusual place or with an unusual name");
        next.push(note("review_observations", format!("Look at the observations: {n} {text}. They are not detections")));
    }
    if f.result == "COMPLETE_NO_MATCH" && f.files_scanned == 0 {
        next.push(note("check_paths", "Check the path. Is this the directory of your website?".into()));
    }
    if let Some(b) = f.baseline.as_ref().filter(|b| b.action == "created") {
        next.push(note("compare_later", format!("Compare later: `{}`", super::command("imvscan scan --baseline", &b.name, "NAME"))));
    }
    let idle: Vec<&str> =
        f.idle.iter().flatten().filter(|p| f.not_used.iter().all(|n| n.provider != provider_name(p))).map(|p| provider_name(p)).collect();
    if !idle.is_empty() {
        next.push(note("import_rules", format!("Import the files of {}, or switch it off: `imvscan feeds list`", idle.join(", "))));
    }
    if next.is_empty() && f.result == "COMPLETE_NO_MATCH" {
        next.push(note("none", "Nothing to do for the files that were checked".into()));
    }
    let duplicates = f.duplicates.as_ref().map(|d| note(if d.groups > 0 { "duplicates_found" } else { "duplicates_none" }, d.text()));
    Overview { headline, statements: statements(f), attention, not_checked, duplicates, next_steps: next }
}

/// Values shown next to the overview in text output.
pub struct Head<'a> {
    pub roots: Vec<&'a str>,
    pub started_at: &'a str,
    pub completed_at: &'a str,
    pub result: &'a str,
    pub exit_code: i64,
    /// None: not recorded.
    pub files_found: Option<u64>,
    pub files_incomplete: Option<u64>,
    pub files_scanned: u64,
    pub files_detected: u64,
    pub findings: u64,
    pub other: OtherFindings,
    /// None: not known.
    pub files_suspicious: Option<u64>,
    /// Files with PHP code that were analysed.
    pub files_analysed: Option<u64>,
    /// None: an older report.
    pub status: Option<StatusCounts>,
    /// Slow-downs and pauses, if there were any: label and text.
    pub held_back: Vec<(&'static str, String)>,
}

impl<'a> Head<'a> {
    pub fn of(r: &'a ScanReport) -> Self {
        Head {
            roots: r.roots.iter().map(String::as_str).collect(),
            started_at: &r.started_at,
            completed_at: &r.completed_at,
            result: r.result,
            exit_code: r.exit_code.into(),
            files_found: Some(r.counts.files_discovered.saturating_sub(r.counts.files_skipped)),
            files_incomplete: Some(r.counts.files_incomplete),
            files_scanned: r.counts.files_scanned,
            files_detected: r.counts.files_detected,
            findings: r.counts.findings,
            other: r.counts.other_findings.clone(),
            files_suspicious: r.counts.files_suspicious,
            files_analysed: r.php_analysis.as_ref().map(|p| p.files_analysed),
            status: Some(r.counts.detection_status.clone()),
            held_back: super::resources::held_back(&serde_json::to_value(&r.resources).unwrap_or_default()),
        }
    }

    pub fn from_report(v: &'a Value) -> Self {
        Head {
            roots: v["roots"].as_array().into_iter().flatten().filter_map(Value::as_str).collect(),
            started_at: v["started_at"].as_str().unwrap_or("unknown"),
            completed_at: v["completed_at"].as_str().unwrap_or("unknown"),
            result: v["result"].as_str().unwrap_or("UNKNOWN"),
            exit_code: v["exit_code"].as_i64().unwrap_or(-1),
            files_found: v["counts"]["files_discovered"]
                .as_u64()
                .map(|n| n.saturating_sub(v["counts"]["files_skipped"].as_u64().unwrap_or(0))),
            files_incomplete: v["counts"]["files_incomplete"].as_u64(),
            files_scanned: v["counts"]["files_scanned"].as_u64().unwrap_or(0),
            files_detected: v["counts"]["files_detected"].as_u64().unwrap_or(0),
            findings: v["counts"]["findings"].as_u64().unwrap_or(0),
            other: OtherFindings::from_report(v).unwrap_or_default(),
            files_suspicious: v["counts"]["files_suspicious"].as_u64(),
            files_analysed: v["php_analysis"]["files_analysed"].as_u64(),
            status: v["counts"]["detection_status"].as_object().map(|s| {
                let n = |k: &str| s.get(k).and_then(Value::as_u64);
                StatusCounts {
                    detected: n("detected").unwrap_or(0),
                    suspicious: n("suspicious"),
                    test_file: n("test_file").unwrap_or(0),
                    no_detection: n("no_detection").unwrap_or(0),
                    not_scanned: n("not_scanned").unwrap_or(0),
                    error: n("error").unwrap_or(0),
                }
            }),
            held_back: super::resources::held_back(&v["resources"]),
        }
    }

    /// The numbers of the result: label and value. Detected and suspicious files are never added,
    /// except as the files to review.
    pub fn numbers(&self) -> Vec<(&'static str, String)> {
        let analysed = self.files_analysed.map(|n| format!("{} with PHP code analysed", count(n, "file", "files")));
        let (suspicious, review) = match self.files_suspicious {
            Some(n) => (
                format!("{}{}", count(n, "file", "files"), analysed.map(|a| format!("  ({a})")).unwrap_or_default()),
                count(self.files_detected + n, "file", "files"),
            ),
            None => (
                "not known: the PHP analysis did not run".to_string(),
                format!("{}, without suspicious files", count(self.files_detected, "file", "files")),
            ),
        };
        let matches = if self.findings > 0 { format!("  ({})", count(self.findings, "rule match", "rule matches")) } else { String::new() };
        let mut rows = vec![
            ("Detected", format!("{}{matches}", count(self.files_detected, "file", "files"))),
            ("Suspicious", suspicious),
            ("Files to review", review),
        ];
        if self.other.files > 0 {
            let files = count(self.other.files, "file", "files");
            rows.push((other::HEADING, format!("{files}, not malware  ({})", self.other.classes_text())));
        }
        if let Some(s) = &self.status {
            let suspicious = s.suspicious.map_or("not known".to_string(), |n| n.to_string());
            // Named only when there is one: it is a test, not a class of real files.
            let test = if s.test_file > 0 { format!(", TEST FILE {}", s.test_file) } else { String::new() };
            rows.push((
                "Every file",
                format!(
                    "DETECTED {}, SUSPICIOUS {suspicious}{test}, NO DETECTION {}, NOT FULLY CHECKED {}, ERROR {}",
                    s.detected, s.no_detection, s.not_scanned, s.error
                ),
            ));
        }
        rows
    }

    /// `5 files found: 4 checked, 1 not fully checked`
    pub fn files_text(&self) -> String {
        match (self.files_found, self.files_incomplete) {
            (Some(all), Some(n)) if n > 0 && n <= all => {
                format!("{} found: {} checked, {n} not fully checked", count(all, "file", "files"), all - n)
            }
            _ => {
                let part = self.status.as_ref().map_or(0, |s| s.not_scanned).min(self.files_scanned);
                let part = if part > 0 { format!(", {part} of them not fully (see Not checked)") } else { String::new() };
                format!("{} checked{part}", count(self.files_scanned, "file", "files"))
            }
        }
    }

    /// `2026-12-24 17:06 UTC, took 10 seconds`. The exact times are in the JSON report.
    fn time_text(&self) -> String {
        let at = |t: &str| crate::metrics::parse_rfc3339(t);
        let (Some(from), Some(to), Some(start)) = (at(self.started_at), at(self.completed_at), self.started_at.get(..16)) else {
            return format!("{} to {}", self.started_at, self.completed_at);
        };
        let took = match u64::try_from(to - from) {
            Err(_) => "duration not known".to_string(),
            Ok(0) => "took less than 1 second".to_string(),
            Ok(s @ 1..120) => format!("took {}", count(s, "second", "seconds")),
            Ok(s @ 120..7200) => format!("took {} minutes", s / 60),
            Ok(s) => format!("took {} hours {} minutes", s / 3600, s % 3600 / 60),
        };
        format!("{} UTC, {took}", start.replace('T', " "))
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

/// True for every scan: the rules see the bytes as they are stored. Archives, PDF files, older Office files and web fonts are recognised
/// and counted; what stands here is not, so nothing can be counted or named.
const NOT_LOOKED_INTO: &str = "compressed or encoded parts that iMVScan does not recognise, for example in PHP archives (phar) and RTF files: not looked into, not counted";

impl Overview {
    /// What this scan left out, and last what every scan leaves out: the list is never empty and never says that nothing was left out.
    pub fn not_checked_lines(&self) -> Vec<String> {
        self.not_checked.iter().map(|n| n.text.clone()).chain([NOT_LOOKED_INTO.to_string()]).collect()
    }
}

/// What the caller adds to the summary.
#[derive(Default)]
pub struct Added<'a> {
    /// The comparison with the previous scan, if made.
    pub compared: Option<&'a str>,
    /// Where the report is kept.
    pub saved: Option<String>,
}

/// The plain summary as text: the numbers first, the result and what to do last, where a reader of a terminal looks.
pub fn summary_text(h: &Head<'_>, o: &Overview, add: &Added<'_>) -> String {
    let mut s = String::from("SUMMARY\n");
    let mut item = |label: &str, lines: &[String]| {
        for (i, l) in lines.iter().enumerate() {
            let _ = writeln!(s, "  {:<15} : {}", if i == 0 { label } else { "" }, field(l));
        }
    };
    item("Scanned", &[h.roots_text()]);
    item("Files", &[h.files_text()]);
    item("Time", &[h.time_text()]);
    for (label, value) in &h.held_back {
        item(label, std::slice::from_ref(value));
    }
    for (label, value) in h.numbers() {
        item(label, &[value]);
    }
    let list = |v: Vec<String>, none: &str| if v.is_empty() { vec![none.to_string()] } else { v };
    item("Statements", &o.statements.iter().map(|x| x.text.clone()).collect::<Vec<_>>());
    item("Needs attention", &list(o.attention.iter().map(|n| n.text.clone()).collect(), "nothing"));
    item("Not checked", &o.not_checked_lines());
    if let Some(d) = &o.duplicates {
        item("Duplicates", std::slice::from_ref(&d.text));
    }
    if let Some(c) = add.compared {
        item("Compared", &[c.to_string()]);
    }
    if let Some(t) = &add.saved {
        item("Saved as", std::slice::from_ref(t));
    }
    item("Result", &[format!("{}  [{}, exit {}]", o.headline, super::result_word(h.result), h.exit_code)]);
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

/// The document root of the site a file belongs to, if its path shows one.
pub(crate) fn site_of(path: &str) -> Option<&str> {
    Some(group_of(path)).filter(|(kind, _)| *kind == "site").map(|(_, site)| site)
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

/// The suspicious file entries of a report: a strong finding and no rule match.
pub fn suspicious(v: &Value) -> impl Iterator<Item = &Value> {
    v["files"].as_array().into_iter().flatten().filter(|f| f["verdict"] == "SUSPICIOUS")
}

/// One strong finding of the native analysis, as text (not escaped).
pub fn suspicion_text(x: &Value) -> String {
    let line = x["line"].as_u64().unwrap_or(0);
    let source = x["source_line"].as_u64().filter(|n| *n != line);
    let source = source.map(|n| format!(" (the data comes from line {n})")).unwrap_or_default();
    let evidence = if x["evidence"] == "php_data_flow" { Evidence::PhpDataFlow.label() } else { "native analysis" };
    format!("line {line}: {}{source}  [{evidence}]", x["reason"].as_str().unwrap_or("unknown"))
}

/// The section with the other findings of `total` files; nothing if there is none.
pub fn other_text(entries: impl Iterator<Item = impl std::borrow::Borrow<Value>>, total: u64, limit: usize, rest: &str) -> String {
    if total == 0 {
        return String::new();
    }
    let files = count(total, "file", "files");
    format!("{} ({files})\n{}\n\n{}", other::HEADING.to_uppercase(), other::ABOUT, files_text(entries, OTHER, total, limit, rest))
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

/// Every provider and every rule author of `findings`, as text (not escaped). A limit of a report cuts
/// the list of rules, never the names of those who made them.
pub fn made_by_text(findings: impl IntoIterator<Item = impl std::borrow::Borrow<Value>>) -> String {
    let (mut providers, mut authors) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
    for x in findings {
        let x = x.borrow();
        providers.insert(x["provider"].as_str().unwrap_or("unknown").to_string());
        authors.extend(x["author"].as_str().map(str::to_string));
    }
    let list = |v: std::collections::BTreeSet<String>| v.into_iter().collect::<Vec<_>>().join("; ");
    let authors = if authors.is_empty() { "none stated".to_string() } else { list(authors) };
    format!("providers: {}; rule authors: {authors}", list(providers))
}

/// Kind of files for [`files_text`]: listed for what matched there besides malware.
pub const OTHER: &str = "other";

/// One file entry: what it is, then the rules that matched and the strong findings of the native
/// analysis. For the kind [`OTHER`] only its other findings.
fn file_text(s: &mut String, f: &Value, kind: &str) {
    let lossy = if f["path_lossy"] == true { "  (path not valid UTF-8; \\u{fffd} marks undecodable bytes)" } else { "" };
    let text = |k: &str, none: &str| field(f[k].as_str().unwrap_or(none)).to_string();
    let label = match kind {
        OTHER => "OTHER",
        _ if f["verdict"] == "SUSPICIOUS" => "SUSPICIOUS",
        _ => "DETECTED",
    };
    let _ = writeln!(s, "{label:<10} : {}{lossy}", text("path", ""));
    if kind == OTHER {
        let _ = writeln!(s, "  Status   : {}", other::status(f));
    }
    let size = f["size"].as_u64().map_or("not recorded".to_string(), |n| count(n, "byte", "bytes"));
    let _ = writeln!(s, "  File     : {size}, owner {}, modified {}", field(&owner_text(f)), text("modified_at", "not recorded"));
    let _ = writeln!(s, "  SHA-256  : {}", text("sha256", "not computed"));
    if f["coverage"] == "PARTIAL" {
        let _ = writeln!(s, "  Note     : this file was not fully checked; there may be more");
    }
    let rules = f[matches_of(kind)].as_array().map(Vec::as_slice).unwrap_or_default();
    for x in rules.iter().take(RULES_TEXT_MAX) {
        if kind == OTHER {
            let _ = writeln!(s, "  Class    : {}", other::class_label(x));
        }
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
        let rest = &rules[RULES_TEXT_MAX..];
        let _ = writeln!(s, "  Not shown: {} ({})", count(rest.len() as u64, "more rule", "more rules"), field(&made_by_text(rest)));
    }
    let strong = f["suspicious"].as_array().filter(|_| kind != OTHER).map(Vec::as_slice).unwrap_or_default();
    for x in strong.iter().take(RULES_TEXT_MAX) {
        let _ = writeln!(s, "  Code     : {}", field(&suspicion_text(x)));
    }
    if strong.len() > RULES_TEXT_MAX {
        let more = count((strong.len() - RULES_TEXT_MAX) as u64, "more finding in the code", "more findings in the code");
        let _ = writeln!(s, "  Not shown: {more}");
    }
}

/// The field of a file entry with the matches that belong to `kind`.
fn matches_of(kind: &str) -> &'static str {
    if kind == OTHER { "other_findings" } else { "findings" }
}

/// The detected, suspicious or [`OTHER`] (`kind`) files as text: at most `limit` (0 = all), then how many were
/// left out, whose rules matched them and where to find them (`rest`). `entries` are all files of the kind.
pub fn files_text(
    mut entries: impl Iterator<Item = impl std::borrow::Borrow<Value>>,
    kind: &str,
    total: u64,
    limit: usize,
    rest: &str,
) -> String {
    let mut s = String::new();
    let mut shown = 0;
    for f in entries.by_ref().take(if limit == 0 { usize::MAX } else { limit }) {
        if shown > 0 {
            s.push('\n');
        }
        file_text(&mut s, f.borrow(), kind);
        shown += 1;
    }
    if total > shown {
        let left_out: Vec<Value> = entries.flat_map(|f| f.borrow()[matches_of(kind)].as_array().cloned().unwrap_or_default()).collect();
        let files = match kind {
            OTHER => count(total - shown, "more file with other findings", "more files with other findings"),
            _ => count(total - shown, &format!("more {kind} file"), &format!("more {kind} files")),
        };
        let _ = writeln!(s, "\nNOT SHOWN  : {files}; {rest}");
        // No rule matched a suspicious file.
        if !left_out.is_empty() {
            let _ = writeln!(s, "  Rules of : {}", field(&made_by_text(&left_out)));
        }
    }
    s
}

/// The EICAR test files of a report.
pub fn test_files(v: &Value) -> impl Iterator<Item = &Value> {
    v["files"].as_array().into_iter().flatten().filter(|f| f["test_file"].is_object())
}

/// `; also recognised by RULE (PROVIDER), ...` for a test file entry, else nothing (not escaped).
pub fn recognised_by_text(f: &Value) -> String {
    let t = |x: &Value, k: &str| x[k].as_str().unwrap_or("unknown").to_string();
    let rules = f["test_file"]["recognised_by"].as_array().map(Vec::as_slice).unwrap_or_default();
    let v: Vec<String> = rules.iter().take(RULES_TEXT_MAX).map(|x| format!("{} ({})", t(x, "rule_name"), t(x, "provider"))).collect();
    if v.is_empty() { String::new() } else { format!("; also recognised by {}, not counted", v.join(", ")) }
}

/// The test files as text, bounded; nothing if there are none.
pub fn test_files_text<'a>(entries: impl Iterator<Item = &'a Value>, total: u64) -> String {
    let (mut s, mut shown) = (String::new(), 0);
    for f in entries.take(FILES_TEXT_MAX) {
        let _ = writeln!(s, "{TEST_FILE_LABEL} : {}  (harmless{})", field(f["path"].as_str().unwrap_or("")), field(&recognised_by_text(f)));
        shown += 1;
    }
    if total > shown {
        let _ = writeln!(s, "NOT SHOWN  : {}", count(total - shown, "more test file", "more test files"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detected_and_suspicious_are_named_apart() {
        let two = |result: &str, detected, suspicious| Facts {
            files_detected: detected,
            findings: detected,
            files_suspicious: Some(suspicious),
            ..facts(result)
        };
        let o = overview(&two("DETECTED", 2, 3));
        assert_eq!(o.headline, "Rules matched in 2 files. The PHP analysis found suspicious code in 3 files more.");
        let texts: Vec<_> = o.attention.iter().map(|n| n.text.as_str()).collect();
        assert_eq!(texts, ["2 files detected (2 rule matches)", "3 files suspicious (no rule matched)"]);
        let o = overview(&two("SUSPICIOUS", 0, 1));
        assert_eq!(o.headline, "No rule matched, but the PHP analysis found suspicious code in 1 file.");
        assert!(o.next_steps.iter().any(|n| n.code == "review_suspicious") && !o.next_steps.iter().any(|n| n.code == "review_files"));
        let o = overview(&Facts { files_incomplete: Some(1), ..two("SUSPICIOUS", 0, 1) });
        assert!(o.headline.ends_with("Not every file was fully checked."), "{}", o.headline);
    }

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
        Facts {
            result: result.into(),
            files_scanned: 5,
            files_suspicious: Some(0),
            files_incomplete: Some(0),
            rules_not_executed: Some(0),
            ..Default::default()
        }
    }

    /// The statement about the CMS comparison reads the block of a report by name: a field with another
    /// name would count as 0, so the block as the scan has it and as the report has it must agree.
    #[test]
    fn the_cms_statement_has_the_numbers_of_the_comparison() {
        let block = |complete, n: [u64; 6]| {
            serde_json::json!({
                "complete": complete, "applications_found": n[0], "applications_modified": n[1],
                "applications_unverifiable": n[2], "packages_modified": n[3], "packages_unverifiable": n[4],
                "unassigned_php_files": n[5],
            })
        };
        for (complete, n, state, text) in [
            (true, [0; 6], "no_application", "no application found"),
            (true, [2, 0, 0, 0, 0, 0], "verified", "2 applications VERIFIED, equal to the named reference"),
            (
                true,
                [1, 0, 0, 0, 0, 3],
                "verified",
                "1 application VERIFIED, equal to the named reference; 3 PHP files outside the comparison",
            ),
            (false, [0; 6], "incomplete", "the comparison is incomplete"),
            (false, [1, 0, 1, 0, 0, 0], "incomplete", "incomplete: 1 application UNVERIFIABLE"),
            (true, [1, 0, 0, 1, 0, 0], "modified", "1 plugin or theme MODIFIED"),
            (
                false,
                [6, 1, 2, 3, 4, 5],
                "modified",
                "1 application MODIFIED; 3 plugins and themes MODIFIED; 2 applications UNVERIFIABLE; \
                 4 plugins and themes UNVERIFIABLE; 5 PHP files outside the comparison; the comparison is incomplete",
            ),
        ] {
            let facts = CmsFacts::from_report(&block(complete, n)).unwrap();
            assert_eq!(facts.statement(), (state, text.to_string()));
            assert!(STATEMENTS.iter().any(|(code, states)| *code == "cms_integrity" && states.contains(&state)));
        }
        assert!(CmsFacts::from_report(&Value::Null).is_none());
    }

    /// A difference or a gap of the comparison is named at the top and has a next step. It is no detection: the result stays.
    #[test]
    fn a_cms_comparison_that_found_something_never_ends_with_nothing_to_do() {
        let codes = |v: &[Note]| v.iter().map(|n| n.code).collect::<Vec<_>>();
        let of = |complete, n: [u64; 5]| {
            let cms = CmsFacts {
                complete,
                found: n[0],
                modified: n[1],
                unverifiable: n[2],
                packages_modified: n[3],
                packages_unverifiable: n[4],
                outside: 0,
            };
            overview(&Facts { cms: Some(cms), ..facts("COMPLETE_NO_MATCH") })
        };
        for (complete, n, attention, next) in [
            (true, [1, 0, 0, 0, 0], vec![], vec!["none"]),
            (true, [1, 1, 0, 0, 0], vec!["cms_differs"], vec!["review_cms"]),
            (true, [1, 0, 0, 2, 0], vec!["cms_differs"], vec!["review_cms"]),
            (false, [1, 0, 0, 0, 0], vec!["cms_incomplete"], vec!["complete_cms"]),
            (false, [1, 0, 1, 0, 0], vec!["cms_incomplete"], vec!["complete_cms"]),
            (false, [2, 1, 1, 0, 3], vec!["cms_differs", "cms_incomplete"], vec!["review_cms", "complete_cms"]),
        ] {
            let o = of(complete, n);
            assert_eq!((codes(&o.attention), codes(&o.next_steps)), (attention, next), "{n:?}");
        }
        let o = of(false, [3, 1, 2, 1, 0]);
        assert_eq!(
            o.attention[0].text,
            "CMS integrity: 1 application and 1 plugin or theme with changed, missing or unexpected files (no detection)"
        );
        assert_eq!(o.attention[1].text, "CMS integrity: 2 applications could not be compared, or not completely");
    }

    /// What a report does not record is not called complete, and an idle provider is always named.
    #[test]
    fn a_statement_claims_only_what_is_recorded() {
        let of = |idle: Option<&[&str]>| {
            let f = Facts { idle: idle.map(|v| v.iter().map(|p| p.to_string()).collect()), ..facts("COMPLETE_NO_MATCH") };
            let v = overview(&f).statements;
            assert!(v.iter().all(|x| STATEMENTS.iter().any(|(code, states)| *code == x.code && states.contains(&x.state))));
            (v[2].state, v[4].state, v[4].text.clone())
        };
        let (coverage, providers, _) = of(None);
        assert_eq!((coverage, providers), ("not_recorded", "not_recorded"));
        let (coverage, providers, _) = of(Some(&[]));
        assert_eq!((coverage, providers), ("full", "complete"));
        let (coverage, providers, text) = of(Some(&["p1"]));
        assert_eq!((coverage, providers), ("limited", "limited"));
        assert!(text.contains("p1"));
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
            assert!(o.headline.contains(HARMLESS), "{r}: {}", o.headline);
            assert_eq!(o.not_checked.len(), 1, "{r}: a reason with no file is not listed");
            assert_eq!((o.not_checked[0].code.as_str(), o.not_checked[0].kind, o.not_checked[0].count), (*r, "incomplete", Some(1)));
            assert!(!o.not_checked[0].text.contains(r), "{r}: explained in words: {}", o.not_checked[0].text);
            assert!(!o.next_steps.iter().any(|n| n.code == "none"), "{r}");
            let texts = o.next_steps.iter().map(|n| &n.text).chain(o.not_checked.iter().map(|n| &n.text));
            assert!(texts.into_iter().all(|t| !t.contains("  ")), "{r}: one line of plain text");
        }
    }

    /// The files that are too large are named, not more than a few, and the setting that includes them too.
    #[test]
    fn files_over_the_size_limit_are_named() {
        let text = |n: u64, named: usize| {
            let o = overview(&Facts {
                files_incomplete: Some(n),
                incomplete_by_reason: BTreeMap::from([("size_limit".into(), n)]),
                too_large: (0..named).map(|i| format!("/w/{i}")).collect(),
                ..facts("INCOMPLETE")
            });
            assert!(o.headline.contains(HARMLESS), "{}", o.headline);
            assert!(o.next_steps.iter().any(|x| x.text.contains("--max-body-size") && x.text.contains("scan.max_body_size")));
            o.not_checked[0].text.clone()
        };
        assert!(text(1, 1).ends_with("the content rules were not applied: /w/0"), "{}", text(1, 1));
        assert!(text(5, 5).ends_with(": /w/0, /w/1, /w/2, /w/3, /w/4"), "{}", text(5, 5));
        assert!(text(2000, 5).ends_with("/w/4 and 1995 more"), "{}", text(2000, 5));
        // A report that does not name them: only the number.
        assert!(text(3, 0).ends_with("were not applied. Show them: `imvscan report coverage`"), "{}", text(3, 0));
        let v = |reasons: Value| serde_json::json!({ "files": [{ "path": "/w/a", "reasons": reasons }, { "path": "/w/b" }] });
        assert_eq!(Facts::from_report(&v(serde_json::json!(["size_limit"]))).too_large, ["/w/a"]);
        assert!(Facts::from_report(&v(serde_json::json!(["io_error"]))).too_large.is_empty());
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
        // A check that did not run is a gap, never "0 suspicious files".
        for (off, text) in [(true, "switched off (--no-php-analysis)"), (false, "made without the PHP analysis")] {
            let o = overview(&Facts { files_suspicious: None, php_analysis_off: off, ..facts("COMPLETE_NO_MATCH") });
            assert_eq!((codes(&o), o.not_checked[0].kind), (vec!["php_analysis_not_run".to_string()], "analysis"));
            assert!(o.not_checked[0].text.contains(text), "{}", o.not_checked[0].text);
        }
        // A report that does not record its gaps says so.
        let o = overview(&Facts { files_incomplete: None, rules_not_executed: None, ..facts("COMPLETE_NO_MATCH") });
        assert_eq!(codes(&o), ["not_recorded", "not_recorded"]);
        // A kernel file system that was left out is named, and does not make the scan incomplete.
        let o = overview(&Facts { excluded_by_reason: BTreeMap::from([("pseudo_filesystem".into(), 2)]), ..facts("COMPLETE_NO_MATCH") });
        assert_eq!((o.not_checked[0].kind, o.attention.len(), o.next_steps[0].code), ("policy", 0, "none"));
        assert_eq!(o.not_checked[0].text, "2 kernel file systems (such as /proc or /sys) not entered: no stored files there");
        // A network file system is named with the way to scan it.
        let o = overview(&Facts { excluded_by_reason: BTreeMap::from([("network_filesystem".into(), 1)]), ..facts("COMPLETE_NO_MATCH") });
        assert_eq!((o.not_checked[0].kind, o.attention.len(), o.next_steps[0].code), ("policy", 0, "scan_network"));
        assert_eq!(o.not_checked[0].text, "1 network file system (such as NFS or SMB) not entered");
        // At most ten FUSE file systems that were entered are named, and the scan stays complete.
        let mut e = crate::reporting::FuseEntered::default();
        (0..12).for_each(|i| e.add(std::path::Path::new(&format!("/m/{i}"))));
        let v = serde_json::json!({ "fuse_entered": e });
        let o = overview(&Facts { fuse_entered: Facts::from_report(&v).fuse_entered, ..facts("COMPLETE_NO_MATCH") });
        assert_eq!((codes(&o).len(), o.attention.len(), o.attention[0].code), (0, 1, "fuse_entered"));
        let t = &o.attention[0].text;
        let named = ": /m/0, /m/1, /m/2, /m/3, /m/4, /m/5, /m/6, /m/7, /m/8, /m/9 and 2 more";
        assert!(t.starts_with("12 FUSE file systems were scanned") && t.ends_with(named), "{t}");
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
