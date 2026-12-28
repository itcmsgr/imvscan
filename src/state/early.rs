// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Findings of a scan that ended early count until a later complete scan has looked at the same files again
// Implements: ADR-021, ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — findings of scans that ended early
// =============================================================================
//! A scan that was stopped, reached its time limit, failed or was killed can have found something. The outputs that
//! show the latest completed scan must not hide that. It counts until a later complete scan has looked at each of these files
//! again. So a scan of a directory above it ends the warning too, also when the file or its directory is gone. A file
//! that the later scan could not read, or did not reach because it lies on another file system, was not looked at. What cannot be decided
//! counts as not looked at. The retention removes the record in the end (`state.retention_days`).

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;

use crate::reporting::{command, scan_command};

use super::{Db, JobLiveness, ScanRow, StateError, job_liveness};

/// The largest report that is read to decide this: `status` and the job for the metrics must stay small. A larger one counts as a
/// scan that did not look at the files, unless its record already says that it checked every file of the same paths.
pub const READ_MAX: u64 = 32 << 20;

/// The parts of a report that are needed. The rest is skipped while reading and takes no memory.
#[derive(Deserialize)]
struct Report {
    scan_id: String,
    #[serde(default)]
    scope_coverage: Scope,
    #[serde(default)]
    signatures: Signatures,
    files: Vec<File>,
}

#[derive(Default, Deserialize)]
struct Signatures {
    not_used: Option<Vec<Provider>>,
}

#[derive(Deserialize)]
struct Provider {
    provider: String,
}

#[derive(Default, Deserialize)]
struct Scope {
    #[serde(default)]
    policy_excluded_by_reason: HashMap<String, u64>,
    #[serde(default)]
    policy_excluded_paths: Vec<Excluded>,
    policy_excluded_paths_truncated: Option<bool>,
}

#[derive(Deserialize)]
struct Excluded {
    path: String,
    reason: String,
}

#[derive(Deserialize)]
struct File {
    path: String,
    #[serde(default)]
    coverage: Option<String>,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    reasons: Vec<Value>,
    #[serde(default)]
    findings: Vec<IgnoredAny>,
}

impl File {
    /// A finding of a malware rule or of the PHP analysis.
    fn found(&self) -> bool {
        !self.findings.is_empty() || self.verdict.as_deref() == Some("SUSPICIOUS")
    }
}

/// The findings of a scan that ended early ([`Db::uncovered_findings`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uncovered {
    pub id: String,
    /// Files.
    pub detected: i64,
    pub suspicious: i64,
    roots: Vec<String>,
    /// A later scan has a report over [`READ_MAX`].
    too_large: bool,
}

impl Uncovered {
    /// The command that shows them.
    pub fn command(&self) -> String {
        command("imvscan report detections", &self.id, "SCAN")
    }

    /// `3 files were DETECTED and 1 file is SUSPICIOUS`
    pub fn found(&self) -> String {
        let files = |n: i64, one: &str, many: &str| if n == 1 { format!("1 file {one}") } else { format!("{n} files {many}") };
        let mut v = Vec::new();
        if self.detected > 0 {
            v.push(files(self.detected, "was DETECTED", "were DETECTED"));
        }
        if self.suspicious > 0 {
            v.push(files(self.suspicious, "is SUSPICIOUS", "are SUSPICIOUS"));
        }
        v.join(" and ")
    }

    /// What the scan that ends the warning needs besides, if single files cannot be looked up in its report.
    pub fn condition(&self) -> &'static str {
        if self.too_large {
            " (every file of these paths must be readable and checked: the report of a later scan is too large to look for single files)"
        } else {
            ""
        }
    }

    /// The paths of the scan that ends the warning: the same again, or the nearest directory above one that is gone.
    fn paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = Vec::new();
        for r in &self.roots {
            // One that this user may not see is not gone.
            let there = Path::new(r).ancestors().find(|a| a.try_exists().unwrap_or(true)).unwrap_or(Path::new("/"));
            let p = there.to_string_lossy().into_owned();
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
        paths
    }

    /// The scan that ends the warning.
    pub fn scan_again(&self) -> String {
        scan_command(&self.paths()).0
    }

    /// What DIRECTORY in [`Uncovered::scan_again`] stands for.
    pub fn directories(&self) -> Vec<String> {
        scan_command(&self.paths()).1.to_vec()
    }

    /// The warning for a reader, one text for each line. A path that is not in the command stands alone.
    pub fn lines(&self) -> Vec<String> {
        let mut v = vec![
            format!("scan {} ended early, but {}. To see them:", self.id, self.found()),
            self.command(),
            format!("A complete scan ends this message{}:", self.condition()),
            self.scan_again(),
        ];
        v.extend(self.directories().iter().map(|d| format!("DIRECTORY: {d}")));
        v
    }
}

/// A file with a finding: its path, and whether it is only suspicious.
type Found = (String, bool);

/// What a complete scan did not look at.
pub(super) struct Gaps {
    /// Files and directories that could not be read, and file systems that were not entered.
    pub(super) trees: Vec<String>,
    /// Files that were not checked to the end.
    files: Vec<String>,
}

pub(super) fn below(path: &str, dir: &str) -> bool {
    Path::new(path).starts_with(dir)
}

/// The report of `s`, if it is there and belongs to it.
fn report(s: &ScanRow) -> Option<Report> {
    let path = Path::new(s.report_path.as_deref()?);
    // Reports are only read from the directory of the reports.
    if path.parent()?.file_name()? != "reports" {
        return None;
    }
    let v: Report = serde_json::from_slice(&crate::platform::read_regular(path, true, READ_MAX).ok()?).ok()?;
    (v.scan_id == s.id).then_some(v)
}

/// Whether the scan left out the rules of `provider` because they might not be used then, by its report. None: not known.
pub fn left_out(s: &ScanRow, provider: &str) -> Option<bool> {
    Some(report(s)?.signatures.not_used?.iter().any(|p| p.provider == provider))
}

fn too_large(s: &ScanRow) -> bool {
    s.report_path.as_deref().is_some_and(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.len() > READ_MAX))
}

pub(super) fn gaps(s: &ScanRow) -> Option<Gaps> {
    let v = report(s)?;
    let reasons = ["other_mount", "pseudo_filesystem", "network_filesystem", "own_rule_file"];
    let left_out = reasons.iter().filter_map(|r| v.scope_coverage.policy_excluded_by_reason.get(*r)).sum::<u64>();
    // The list is not complete: which ones are missing is not known.
    if left_out > 0 && v.scope_coverage.policy_excluded_paths_truncated != Some(false) {
        return None;
    }
    let excluded = v.scope_coverage.policy_excluded_paths.into_iter().filter(|x| reasons.contains(&x.reason.as_str()));
    let mut g = Gaps { trees: excluded.map(|x| x.path).collect(), files: Vec::new() };
    for f in v.files.into_iter().filter(|f| f.coverage.as_deref() != Some("COMPLETE")) {
        // With a finding of its own it was looked at.
        if f.found() {
            continue;
        }
        let read = f.reasons.iter().all(|r| r != "permission_denied" && r != "io_error");
        if read { g.files.push(f.path) } else { g.trees.push(f.path) }
    }
    Some(g)
}

impl Db {
    /// Scans that ended early, or without a report, and found something that no later scan has looked at again,
    /// newest first. What they found counts like the findings of the latest completed scan.
    pub fn uncovered_findings(&self) -> Result<Vec<Uncovered>, StateError> {
        let mut st =
            self.conn.prepare("SELECT scan_id, SUM(status = 'DETECTED'), SUM(status = 'SUSPICIOUS') FROM detections GROUP BY scan_id")?;
        let saved: HashMap<String, (i64, i64)> =
            st.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?.collect::<Result<_, _>>()?;
        let rows = self.scans_since(0)?;
        let mut known: HashMap<&str, Option<Gaps>> = HashMap::new();
        let mut out = Vec::new();
        for (i, s) in rows.iter().enumerate() {
            // A record can say `running` after its process was killed.
            if s.status == "complete" || (s.status == "running" && matches!(job_liveness(s), JobLiveness::Running)) {
                continue;
            }
            let (d, u) = saved.get(&s.id).copied().unwrap_or_default();
            let (detected, suspicious) = (s.files_detected.unwrap_or(0).max(d), s.files_suspicious.unwrap_or(0).max(u));
            if detected + suspicious == 0 {
                continue;
            }
            // The usual case, without reading a report: the same paths, and every file was checked.
            let simple = |r: &&ScanRow| r.files_incomplete == Some(0) && s.roots.iter().all(|x| r.roots.contains(x));
            let later: Vec<&ScanRow> = rows[..i].iter().filter(|r| r.status == "complete").collect();
            // Without the PHP analysis nothing was said about suspicious code.
            let analysed = |r: &ScanRow| r.files_suspicious.is_some();
            let (mut left_d, mut left_u, mut large) = (detected, suspicious, false);
            for r in later.iter().copied().filter(|r| simple(r)) {
                left_d = 0;
                left_u = if analysed(r) { 0 } else { left_u };
            }
            if left_d + left_u > 0 {
                let mut found = self.found_by(s, detected + suspicious)?;
                for r in later {
                    let inside = |f: &Found| (!f.1 || analysed(r)) && r.roots.iter().any(|x| below(&f.0, x));
                    if !found.iter().any(inside) {
                        continue;
                    }
                    let Some(g) = known.entry(&r.id).or_insert_with(|| gaps(r)) else {
                        large |= too_large(r);
                        continue;
                    };
                    found.retain(|f| !inside(f) || g.trees.iter().any(|t| below(&f.0, t)) || g.files.contains(&f.0));
                }
                left_d = if found.iter().any(|f| !f.1) { left_d } else { 0 };
                left_u = if found.iter().any(|f| f.1) { left_u } else { 0 };
            }
            if left_d + left_u > 0 {
                out.push(Uncovered { id: s.id.clone(), detected: left_d, suspicious: left_u, roots: s.roots.clone(), too_large: large });
            }
        }
        Ok(out)
    }

    /// The files with findings of a scan that ended early. If they are not all known by name: its start paths instead.
    fn found_by(&self, s: &ScanRow, wanted: i64) -> Result<Vec<Found>, StateError> {
        let mut st = self.conn.prepare("SELECT path, status = 'SUSPICIOUS' FROM detections WHERE scan_id = ?1")?;
        let mut found: Vec<Found> = st
            .query_map([&s.id], |r| Ok((String::from_utf8_lossy(&r.get::<_, Vec<u8>>(0)?).into_owned(), r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        if found.is_empty()
            && let Some(v) = report(s)
        {
            found = v.files.into_iter().filter(File::found).map(|f| (f.path, f.findings.is_empty())).collect();
        }
        if (found.len() as i64) < wanted {
            found = s.roots.iter().flat_map(|r| [(r.clone(), false), (r.clone(), true)]).collect();
        }
        Ok(found)
    }
}
