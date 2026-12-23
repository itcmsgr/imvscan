// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Detections new, still present, gone or not verified since the previous report of the same scope
// Implements: ADR-044
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — comparison of persisted reports with tests
// =============================================================================
//! What changed since the previous report of the same scope: files newly detected, still
//! present, and gone.
//!
//! A pure function of two persisted reports; nothing is read from the scanned files. A file that
//! was detected before is "gone" only if this scan could have found it: when the file, or a
//! directory above it, was not checked this time, or not as far as before, it is listed as
//! "not verified" instead.
//!
//! A report lists only a bounded part of what a scan left out. So the scan itself, which knows all
//! of it, records what became of the files detected before ([`PreviousDetections`]). Without that
//! record (a report of an older program, or another previous scan) everything the report cannot
//! prove is not verified.
//!
//! Files are identified by the exact bytes of their path (`path_hex` when they are not UTF-8).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

use super::escape::field;
use super::operator::detected;
use crate::model::{Coverage, Disposition, FileResult};

/// Files listed per category in the comparison; the rest is counted.
pub const COMPARE_FILES_MAX: usize = 1000;
/// Files listed per category in text output.
pub const COMPARE_TEXT_MAX: usize = 20;

pub const PREVIOUS_SCAN: &str = "PREVIOUS_SCAN";
/// No earlier completed scan of the same roots with the same scan policy.
pub const NO_BASELINE: &str = "NO_BASELINE";
/// There was one, but its report cannot be read any more.
pub const PREVIOUS_REPORT_UNAVAILABLE: &str = "PREVIOUS_REPORT_UNAVAILABLE";

#[derive(Debug, Serialize)]
pub struct Comparison {
    /// One of [`PREVIOUS_SCAN`], [`NO_BASELINE`], [`PREVIOUS_REPORT_UNAVAILABLE`].
    pub baseline: &'static str,
    pub previous_scan_id: Option<String>,
    pub previous_completed_at: Option<String>,
    /// Null unless the baseline is `PREVIOUS_SCAN`: nothing was compared.
    pub changes: Option<Changes>,
}

#[derive(Debug, Serialize)]
pub struct Changes {
    /// Whether the two scans used different signature generations: a file can then be new or
    /// gone although it did not change. Null when a report does not say.
    pub signatures_changed: Option<bool>,
    /// The same for the program version. Null when a report does not say.
    pub engine_version_changed: Option<bool>,
    pub new: Files,
    pub still_present: Files,
    /// Detected before and not detected now, although the path was checked or no longer exists.
    pub gone: Files,
    /// Detected before; not checked this time, so nothing can be said.
    pub not_verified: Files,
    /// The list of paths left out by policy was cut in this report. No file is listed as gone
    /// because of that: what the report cannot prove is not verified.
    pub exclusions_truncated: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Files {
    pub count: u64,
    pub files: Vec<ChangedFile>,
    pub omitted: u64,
}

#[derive(Debug, Serialize)]
pub struct ChangedFile {
    pub path: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub path_lossy: bool,
    /// The exact bytes of a path that is not valid UTF-8.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
    /// Files not verified: one of the `NOT_VERIFIED_*` values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// New files: false when the previous scan did not check this path, so the file may be older;
    /// absent when the previous report does not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previously_checked: Option<bool>,
    /// Files still present: whether the SHA-256 differs; absent when one of the two is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_changed: Option<bool>,
    /// Normalised views in which a rule matched. Description only: files are compared by path,
    /// so a report that does not record the view (before 0.6) makes no file new.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub content_views: BTreeSet<String>,
}

impl Files {
    fn push(&mut self, f: ChangedFile) {
        self.count += 1;
        if self.files.len() < COMPARE_FILES_MAX {
            self.files.push(f);
        } else {
            self.omitted += 1;
        }
    }
}

/// The file, or a directory above it, was left out, not readable or not checked to the end.
pub const NOT_VERIFIED_NOT_CHECKED: &str = "not_checked";
/// It is recognised as an archive now, and what is inside was not checked.
pub const NOT_VERIFIED_CONTAINER: &str = "container_not_unpacked";
/// A rule matched its normalised text or HTML before; its content is no such text any more.
pub const NOT_VERIFIED_NO_VIEW: &str = "normalized_view_missing";
/// The report does not hold enough to tell.
pub const NOT_VERIFIED_UNKNOWN: &str = "not_known";
/// Values of `reason` of a file that is not verified.
pub const NOT_VERIFIED_REASONS: &[&str] = &[NOT_VERIFIED_NOT_CHECKED, NOT_VERIFIED_CONTAINER, NOT_VERIFIED_NO_VIEW, NOT_VERIFIED_UNKNOWN];

/// What this scan knows about the files that the previous comparable scan had detected and this
/// one did not. Part of the scan report; a file not listed here (with `omitted` 0) was checked
/// at least as far as before, or no longer exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviousDetections {
    pub previous_scan_id: String,
    /// At most [`COMPARE_FILES_MAX`].
    pub not_verified: Vec<NotVerified>,
    pub omitted: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotVerified {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
    pub reason: &'static str,
}

/// A detected file of a persisted report, reduced to what [`previous_detections`] needs. A report
/// can be large; its other parts are skipped while it is read.
#[derive(Debug)]
pub struct Before {
    path: String,
    path_hex: Option<String>,
    /// Exact path bytes; `None` for a path that is not UTF-8 in a report before 0.6.
    key: Option<Vec<u8>>,
    in_view: bool,
}

/// The detected files of the persisted report in `input`, and its scan id.
pub fn read_detections(input: impl std::io::Read) -> serde_json::Result<(String, Vec<Before>)> {
    use serde::de::{Deserialize, Deserializer, IgnoredAny, SeqAccess, Visitor};
    #[derive(serde::Deserialize)]
    struct View {
        content_view: Option<IgnoredAny>,
    }
    #[derive(serde::Deserialize)]
    struct File {
        path: String,
        #[serde(default)]
        path_lossy: bool,
        path_hex: Option<String>,
        #[serde(default)]
        findings: Vec<View>,
    }
    struct Detected(Vec<Before>);
    impl<'de> Deserialize<'de> for Detected {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Detected;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a list of files")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Detected, A::Error> {
                    let mut v = Vec::new();
                    while let Some(f) = a.next_element::<File>()? {
                        if !f.findings.is_empty() {
                            let key = exact(&f.path, f.path_lossy, f.path_hex.as_deref());
                            v.push(Before {
                                in_view: f.findings.iter().any(|x| x.content_view.is_some()),
                                key,
                                path: f.path,
                                path_hex: f.path_hex,
                            });
                        }
                    }
                    Ok(Detected(v))
                }
            }
            d.deserialize_seq(V)
        }
    }
    #[derive(serde::Deserialize)]
    struct Report {
        scan_id: String,
        files: Detected,
    }
    let r: Report = serde_json::from_reader(input)?;
    Ok((r.scan_id, r.files.0))
}

/// The path and every directory above it.
fn with_parents(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let parents = path.iter().enumerate().filter(|(_, b)| **b == b'/').map(|(i, _)| if i == 0 { &b"/"[..] } else { &path[..i] });
    std::iter::once(path).chain(parents)
}

/// What became of the files that scan `previous_scan_id` detected, from all results of this scan.
pub fn previous_detections(previous_scan_id: String, before: &[Before], files: &[FileResult]) -> PreviousDetections {
    // Only the results at or above one of these paths matter.
    let mut at: HashMap<&[u8], Option<&FileResult>> =
        before.iter().filter_map(|b| b.key.as_deref()).flat_map(with_parents).map(|p| (p, None)).collect();
    for f in files {
        if let Some(x) = at.get_mut(f.path_bytes.as_slice()) {
            *x = Some(f);
        }
    }
    let unchecked = |f: &FileResult| f.disposition != Disposition::Scanned || f.coverage == Coverage::Partial;
    let mut r = PreviousDetections { previous_scan_id, not_verified: Vec::new(), omitted: 0 };
    for b in before {
        let Some(key) = b.key.as_deref() else { continue };
        let reason = match at[key] {
            Some(f) if !f.findings.is_empty() => continue,
            Some(f) if unchecked(f) => NOT_VERIFIED_NOT_CHECKED,
            Some(f) if f.coverage == Coverage::NotUnpacked => NOT_VERIFIED_CONTAINER,
            Some(f) if b.in_view && f.view_missing => NOT_VERIFIED_NO_VIEW,
            Some(_) => continue,
            None if with_parents(key).any(|p| at[p].is_some_and(unchecked)) => NOT_VERIFIED_NOT_CHECKED,
            None => continue,
        };
        if r.not_verified.len() < COMPARE_FILES_MAX {
            r.not_verified.push(NotVerified { path: b.path.clone(), path_hex: b.path_hex.clone(), reason });
        } else {
            r.omitted += 1;
        }
    }
    r
}

/// The exact bytes of a path of a report; `None` when the report does not have them.
fn exact(path: &str, lossy: bool, hex: Option<&str>) -> Option<Vec<u8>> {
    match hex {
        Some(h) => {
            let h = h.as_bytes();
            let digit = |b: u8| char::from(b).to_digit(16).map(|d| d as u8);
            h.len().is_multiple_of(2).then(|| h.chunks(2).map(|c| Some(digit(c[0])? << 4 | digit(c[1])?)).collect())?
        }
        None if lossy => None,
        None => Some(path.as_bytes().to_vec()),
    }
}

fn key(f: &Value) -> Option<Vec<u8>> {
    exact(f["path"].as_str()?, f["path_lossy"] == true, f["path_hex"].as_str())
}

/// Why a file that this report does not list as detected is not verified, or whether the scan
/// before had checked a file: what the report says about the paths it did not (fully) check.
struct Unchecked {
    paths: BTreeSet<Vec<u8>>,
    containers: BTreeSet<Vec<u8>>,
    everything: bool,
    /// More was left out than the report lists.
    truncated: bool,
}

impl Unchecked {
    fn of(v: &Value) -> Self {
        let files = || v["files"].as_array().into_iter().flatten();
        let list = |k: &str| v["detection_coverage"][k].as_array().into_iter().flatten();
        let partial = files().filter(|f| f["disposition"] != "SCANNED" || f["coverage"] == "PARTIAL");
        let excluded = v["scope_coverage"]["policy_excluded_paths"].as_array().into_iter().flatten();
        Unchecked {
            paths: partial.chain(excluded).filter_map(key).collect(),
            containers: files()
                .filter(|f| f["coverage"] == "NOT_UNPACKED")
                .filter_map(key)
                .chain(list("container_paths").filter_map(|p| Some(p.as_str()?.as_bytes().to_vec())))
                .collect(),
            everything: v["complete"] == false || v["interrupted"].is_object(),
            truncated: v["scope_coverage"]["policy_excluded_paths_truncated"] == true
                || v["detection_coverage"]["container_paths_truncated"] == true,
        }
    }

    /// The path itself or a directory above it was not checked.
    fn covers(&self, path: &[u8]) -> bool {
        self.everything || with_parents(path).any(|p| self.paths.contains(p))
    }
}

/// What the current report says about a file detected before and not now: the reason why it is
/// not verified, or `None` if it is gone.
struct Verdicts<'a> {
    unchecked: Unchecked,
    /// The scan's own record, if it is about the previous report at hand and complete.
    recorded: Option<BTreeMap<Vec<u8>, &'a str>>,
}

impl<'a> Verdicts<'a> {
    fn of(current: &'a Value, previous: &Value) -> Self {
        let p = &current["previous_detections"];
        let same = p["previous_scan_id"].is_string() && p["previous_scan_id"] == previous["scan_id"] && p["omitted"] == 0;
        let recorded = same.then(|| {
            let l = p["not_verified"].as_array().into_iter().flatten();
            l.filter_map(|f| Some((exact(f["path"].as_str()?, false, f["path_hex"].as_str())?, f["reason"].as_str()?))).collect()
        });
        Verdicts { unchecked: Unchecked::of(current), recorded }
    }

    fn not_verified(&self, path: &[u8], was: &Value) -> Option<&'a str> {
        if self.unchecked.covers(path) {
            return Some(NOT_VERIFIED_NOT_CHECKED);
        }
        if let Some(r) = &self.recorded {
            return r.get(path).copied();
        }
        if self.unchecked.containers.contains(path) {
            return Some(NOT_VERIFIED_CONTAINER);
        }
        // A file that was checked and did not match is not in the report.
        (self.unchecked.truncated || !views(was).is_empty()).then_some(NOT_VERIFIED_UNKNOWN)
    }
}

/// Normalised views in which a rule matched the file.
fn views(f: &Value) -> BTreeSet<String> {
    f["findings"].as_array().into_iter().flatten().filter_map(|x| x["content_view"].as_str()).map(str::to_string).collect()
}

/// Compare the report of a scan with the report of an earlier scan of the same scope.
pub fn changes(current: &Value, previous: &Value) -> Changes {
    // By exact path, and what an older report only names with replacement characters.
    fn index(v: &Value) -> (BTreeMap<Vec<u8>, &Value>, Vec<&Value>) {
        let (exact, inexact): (Vec<_>, Vec<_>) = detected(v).map(|f| (key(f), f)).partition(|(k, _)| k.is_some());
        (exact.into_iter().filter_map(|(k, f)| Some((k?, f))).collect(), inexact.into_iter().map(|(_, f)| f).collect())
    }
    let ((mut now, now_inexact), (mut before, before_inexact)) = (index(current), index(previous));
    let (verdicts, skipped_before) = (Verdicts::of(current, previous), Unchecked::of(previous));
    let entry = |f: &Value| ChangedFile {
        path: f["path"].as_str().unwrap_or_default().to_string(),
        path_lossy: f["path_lossy"] == true,
        path_hex: f["path_hex"].as_str().map(str::to_string),
        reason: None,
        previously_checked: None,
        content_changed: None,
        content_views: views(f),
    };
    let (mut new, mut still_present, mut gone, mut not_verified) = (Files::default(), Files::default(), Files::default(), Files::default());
    let mut present = |f: &Value, b: &Value| {
        let content_changed = f["sha256"].as_str().zip(b["sha256"].as_str()).map(|(x, y)| x != y);
        still_present.push(ChangedFile { content_changed, ..entry(f) });
    };
    // A name that one of the two reports does not have exactly: one file with the same text stands
    // for one file, and nothing is concluded from the rest.
    let same_text = |m: &BTreeMap<Vec<u8>, &Value>, f: &Value| {
        m.iter().find(|(_, x)| x["path_lossy"] == true && x["path"] == f["path"]).map(|(k, _)| k.clone())
    };
    let mut left: Vec<&Value> = Vec::new();
    for b in before_inexact {
        match same_text(&now, b).and_then(|k| now.remove(&k)) {
            Some(f) => present(f, b),
            None => left.push(b),
        }
    }
    for f in now_inexact {
        let old = left.iter().position(|b| b["path"] == f["path"]).map(|i| left.remove(i));
        match old.or_else(|| same_text(&before, f).and_then(|k| before.remove(&k))) {
            Some(b) => present(f, b),
            None => new.push(entry(f)),
        }
    }
    for b in left {
        not_verified.push(ChangedFile { reason: Some(NOT_VERIFIED_UNKNOWN.into()), ..entry(b) });
    }
    for (path, f) in &now {
        match before.get(path) {
            Some(b) => present(f, b),
            None => {
                let previously_checked =
                    if skipped_before.covers(path) { Some(false) } else { (!skipped_before.truncated).then_some(true) };
                new.push(ChangedFile { previously_checked, ..entry(f) });
            }
        }
    }
    for (path, f) in before.iter().filter(|(p, _)| !now.contains_key(*p)) {
        match verdicts.not_verified(path, f) {
            Some(r) => not_verified.push(ChangedFile { reason: Some(r.to_string()), ..entry(f) }),
            None => gone.push(entry(f)),
        }
    }
    let differs = |of: fn(&Value) -> &Value| of(current).as_str().zip(of(previous).as_str()).map(|(a, b)| a != b);
    Changes {
        signatures_changed: differs(|v| &v["options"]["generation"]),
        engine_version_changed: differs(|v| &v["build"]["engine_version"]),
        new,
        still_present,
        gone,
        not_verified,
        exclusions_truncated: current["scope_coverage"]["policy_excluded_paths_truncated"] == true,
    }
}

impl Comparison {
    /// One line for the plain summary (not escaped).
    pub fn line(&self) -> String {
        let id = self.previous_scan_id.as_deref().unwrap_or("unknown");
        let Some(c) = &self.changes else {
            return if self.baseline == NO_BASELINE {
                "no earlier scan of the same paths with the same settings to compare with".into()
            } else {
                format!("the report of the previous scan {id} is not available")
            };
        };
        let mut s = format!("{} new, {} still present, {} gone", c.new.count, c.still_present.count, c.gone.count);
        if c.not_verified.count > 0 {
            let _ = write!(s, ", {} not verified", c.not_verified.count);
        }
        let _ = write!(s, " since {} ({id})", self.previous_completed_at.as_deref().unwrap_or("unknown"));
        s
    }

    /// Remarks that belong to the numbers.
    pub fn remarks(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        let Some(c) = &self.changes else { return v };
        if c.signatures_changed == Some(true) {
            v.push("The signatures changed between the two scans: a file can be new or gone without a change of the file.");
        }
        if c.engine_version_changed == Some(true) {
            v.push(
                "The program version changed between the two scans: new detections may come from the new program version, \
                 without a change of the file.",
            );
        }
        if c.not_verified.count > 0 {
            v.push(
                "Not verified: detected before, but the file or a directory above it was not checked this time, or not as far \
                 as before. This is no sign that it is gone.",
            );
        }
        v
    }

    /// The whole comparison as text, bounded per category.
    pub fn text(&self) -> String {
        let mut s = format!("Compared   : {}\n", field(&self.line()));
        for r in self.remarks() {
            let _ = writeln!(s, "Note       : {r}");
        }
        let Some(c) = &self.changes else { return s };
        for (label, f) in [("NEW", &c.new), ("STILL PRESENT", &c.still_present), ("GONE", &c.gone), ("NOT VERIFIED", &c.not_verified)] {
            if f.count == 0 {
                continue;
            }
            let _ = writeln!(s, "{label} ({})", f.count);
            for x in f.files.iter().take(COMPARE_TEXT_MAX) {
                let _ = writeln!(s, "  {}{}", field(&x.path), field(&x.remark()));
            }
            let more = f.count.saturating_sub(COMPARE_TEXT_MAX as u64);
            if more > 0 {
                let _ = writeln!(s, "  Not shown: {more} more");
            }
        }
        s
    }
}

impl ChangedFile {
    /// What else is known about the change, as text.
    pub fn remark(&self) -> String {
        let mut s = if let Some(r) = self.reason.as_deref() {
            let text = match r {
                NOT_VERIFIED_NOT_CHECKED => "not checked this time",
                NOT_VERIFIED_CONTAINER => "an archive now; what is inside was not checked",
                NOT_VERIFIED_NO_VIEW => "not text any more; the rules for text were not applied",
                _ => "the report does not say whether it was checked",
            };
            format!("  ({text})")
        } else if self.previously_checked == Some(false) {
            "  (not checked in the previous scan)".to_string()
        } else if self.content_changed == Some(true) {
            "  (content changed)".to_string()
        } else {
            String::new()
        };
        if !self.content_views.is_empty() {
            let views: Vec<String> = self.content_views.iter().map(|v| v.replace('_', " ")).collect();
            let _ = write!(s, "  (match in {})", views.join(" and "));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_recorded_content_view_does_not_make_a_known_detection_new() {
        let report = |schema: &str, finding: Value| {
            json!({ "schema_version": schema, "complete": true, "options": { "generation": "1" }, "files": [
                { "path": "/w/a.php", "disposition": "SCANNED", "coverage": "COMPLETE", "sha256": "00", "findings": [finding] }
            ] })
        };
        let old = report("0.5", json!({ "engine": "pattern", "rule_id": "a.ndb:1:X" }));
        let new = report("0.6", json!({ "engine": "pattern", "rule_id": "a.ndb:1:X", "content_view": "normalized_text" }));
        for (now, before) in [(&new, &old), (&old, &new), (&new, &new)] {
            let c = changes(now, before);
            assert_eq!((c.new.count, c.still_present.count, c.gone.count, c.not_verified.count), (0, 1, 0, 0));
            assert_eq!(c.still_present.files[0].content_changed, Some(false));
        }
        assert_eq!(changes(&new, &old).still_present.files[0].remark(), "  (match in normalized text)");
        assert_eq!(changes(&old, &new).still_present.files[0].remark(), "");
        assert!(!json!(changes(&old, &new)).to_string().contains("content_views"));
    }

    fn scan(id: &str, files: Value) -> Value {
        json!({ "scan_id": id, "complete": true, "options": { "generation": "1" }, "build": { "engine_version": "1" }, "files": files,
                "scope_coverage": { "policy_excluded_paths": [], "policy_excluded_paths_truncated": false },
                "detection_coverage": { "container_paths": [], "container_paths_truncated": false } })
    }

    fn hit(path: &str) -> Value {
        json!({ "path": path, "disposition": "SCANNED", "coverage": "COMPLETE", "sha256": "00", "findings": [{ "rule_id": "r" }] })
    }

    fn lossy(path: &str, hex: Option<&str>) -> Value {
        let mut f = hit(path);
        f["path_lossy"] = json!(true);
        if let Some(h) = hex {
            f["path_hex"] = json!(h);
        }
        f
    }

    /// (new, still present, gone, not verified)
    fn numbers(c: &Changes) -> (u64, u64, u64, u64) {
        (c.new.count, c.still_present.count, c.gone.count, c.not_verified.count)
    }

    #[test]
    fn nothing_is_gone_when_a_cut_list_could_hold_the_reason() {
        let before = scan("A", json!([hit("/w/a")]));
        let mut now = scan("B", json!([]));
        assert_eq!(numbers(&changes(&now, &before)), (0, 0, 1, 0));
        for (block, flag) in [("scope_coverage", "policy_excluded_paths_truncated"), ("detection_coverage", "container_paths_truncated")] {
            let mut now = now.clone();
            now[block][flag] = json!(true);
            let c = changes(&now, &before);
            assert_eq!((numbers(&c), c.not_verified.files[0].reason.as_deref()), ((0, 0, 0, 1), Some(NOT_VERIFIED_UNKNOWN)), "{flag}");
            // The record of the scan itself is exact: nothing left out covers this file.
            now["previous_detections"] = json!({ "previous_scan_id": "A", "not_verified": [], "omitted": 0 });
            assert_eq!(numbers(&changes(&now, &before)), (0, 0, 1, 0), "{flag}");
            // Not when it is about another scan, or cut itself.
            now["previous_detections"]["omitted"] = json!(1);
            assert_eq!(numbers(&changes(&now, &before)), (0, 0, 0, 1), "{flag}");
            now["previous_detections"] = json!({ "previous_scan_id": "Z", "not_verified": [], "omitted": 0 });
            assert_eq!(numbers(&changes(&now, &before)), (0, 0, 0, 1), "{flag}");
        }
        // The place of a new file may have been left out before: not claimed as checked.
        let mut cut = scan("A", json!([]));
        cut["scope_coverage"]["policy_excluded_paths_truncated"] = json!(true);
        assert_eq!(changes(&before, &cut).new.files[0].previously_checked, None);
        // Listed as an archive.
        now["detection_coverage"]["container_paths"] = json!(["/w/a"]);
        assert_eq!(changes(&now, &before).not_verified.files[0].reason.as_deref(), Some(NOT_VERIFIED_CONTAINER));
    }

    #[test]
    fn a_match_in_a_view_is_gone_only_with_a_record() {
        let mut before = scan("A", json!([hit("/w/a")]));
        before["files"][0]["findings"][0]["content_view"] = json!("normalized_text");
        let mut now = scan("B", json!([]));
        assert_eq!(numbers(&changes(&now, &before)), (0, 0, 0, 1));
        now["previous_detections"] = json!({ "previous_scan_id": "A", "not_verified": [], "omitted": 0 });
        assert_eq!(numbers(&changes(&now, &before)), (0, 0, 1, 0));
        now["previous_detections"]["not_verified"] = json!([{ "path": "/w/a", "reason": NOT_VERIFIED_NO_VIEW }]);
        let c = changes(&now, &before);
        assert_eq!(
            c.not_verified.files[0].remark(),
            "  (not text any more; the rules for text were not applied)  (match in normalized text)"
        );
    }

    #[test]
    fn paths_that_look_the_same_are_told_apart_by_their_bytes() {
        let (a, b) = (lossy("/w/\u{fffd}", Some("2f772fff")), lossy("/w/\u{fffd}", Some("2f772ffe")));
        let both = scan("A", json!([a, b]));
        let c = changes(&scan("B", json!([b])), &both);
        assert_eq!(numbers(&c), (0, 1, 1, 0));
        assert_eq!(
            (c.still_present.files[0].path_hex.as_deref(), c.gone.files[0].path_hex.as_deref()),
            (Some("2f772ffe"), Some("2f772fff"))
        );
        assert_eq!(numbers(&changes(&both, &scan("B", json!([b])))), (1, 1, 0, 0));
        // A report without the bytes: one file stands for one, the other is not verified.
        let old = scan("A", json!([lossy("/w/\u{fffd}", None), lossy("/w/\u{fffd}", None)]));
        assert_eq!(numbers(&changes(&both, &old)), (0, 2, 0, 0));
        assert_eq!(numbers(&changes(&old, &both)), (0, 2, 0, 0));
        assert_eq!(numbers(&changes(&scan("B", json!([b])), &old)), (0, 1, 0, 1));
        assert_eq!(numbers(&changes(&scan("B", json!([])), &old)), (0, 0, 0, 2));
        // A valid name that contains the replacement character is another file.
        assert_eq!(numbers(&changes(&scan("B", json!([hit("/w/\u{fffd}")])), &both)), (1, 0, 2, 0));
    }

    #[test]
    fn another_program_version_is_said() {
        let compared = |current: &Value, previous: &Value| Comparison {
            baseline: PREVIOUS_SCAN,
            previous_scan_id: None,
            previous_completed_at: None,
            changes: Some(changes(current, previous)),
        };
        let (old, mut new) = (scan("A", json!([])), scan("B", json!([])));
        assert_eq!(compared(&new, &old).changes.unwrap().engine_version_changed, Some(false));
        assert!(compared(&new, &old).remarks().is_empty());
        new["build"]["engine_version"] = json!("2");
        let c = compared(&new, &old);
        assert!(c.text().contains("new detections may come from the new program version"), "{}", c.text());
        new["build"] = Value::Null;
        assert_eq!(compared(&new, &old).changes.unwrap().engine_version_changed, None);
    }

    #[test]
    fn a_scan_records_what_became_of_earlier_detections() {
        use crate::model::{Finding, Reason};
        let report = json!({ "schema_version": "0.6", "scan_id": "A", "files": [
            hit("/w/still"), hit("/w/gone"), hit("/w/clean"), hit("/w/zip"), hit("/w/big"), hit("/w/link/x"), hit("/w/view"),
            { "path": "/w/other", "findings": [] }, lossy("/w/\u{fffd}", Some("2f772fff")), lossy("/w/\u{fffd}", None),
        ], "roots": ["/w"] });
        let (id, mut before) = read_detections(report.to_string().as_bytes()).unwrap();
        assert_eq!((id.as_str(), before.len()), ("A", 9));
        before[6].in_view = true;
        let result = |path: &[u8], d, reasons: Vec<Reason>, incomplete| {
            let text = String::from_utf8_lossy(path);
            let mut r = FileResult::new(text.to_string(), text.as_bytes() != path, 1, d, reasons, vec![], incomplete, 1);
            r.set_path(path);
            r
        };
        let ok = |p: &[u8]| result(p, Disposition::Scanned, vec![], false);
        let mut still = ok(b"/w/still");
        still.findings.push(
            serde_json::from_value::<Finding>(json!({
            "engine": "hash", "rule_id": "r", "rule_name": "r", "source": "s", "provider": "p" }))
            .unwrap(),
        );
        let mut view = ok(b"/w/view");
        view.view_missing = true;
        let mut clean = ok(b"/w/clean");
        clean.view_missing = true;
        let files = [
            still,
            clean,
            view,
            result(b"/w/zip", Disposition::Scanned, vec![Reason::ContainerNotUnpacked("zip".into())], true),
            result(b"/w/big", Disposition::Scanned, vec![Reason::SizeLimit], true),
            result(b"/w/link", Disposition::Skipped, vec![Reason::Symlink], false),
            result(b"/w/\xff", Disposition::Error, vec![Reason::PermissionDenied], true),
        ];
        let r = previous_detections(id, &before, &files);
        let got: Vec<_> = r.not_verified.iter().map(|f| (f.path.as_str(), f.path_hex.as_deref(), f.reason)).collect();
        assert_eq!(
            got,
            [
                ("/w/zip", None, NOT_VERIFIED_CONTAINER),
                ("/w/big", None, NOT_VERIFIED_NOT_CHECKED),
                ("/w/link/x", None, NOT_VERIFIED_NOT_CHECKED),
                ("/w/view", None, NOT_VERIFIED_NO_VIEW),
                ("/w/\u{fffd}", Some("2f772fff"), NOT_VERIFIED_NOT_CHECKED),
            ]
        );
        assert_eq!((r.previous_scan_id.as_str(), r.omitted), ("A", 0));
    }
}
