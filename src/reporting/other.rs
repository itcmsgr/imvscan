// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Other findings of a report (possibly unwanted programs, vulnerable versions, spam): numbers and words
// Implements: ADR-043, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — classes of findings apart from malware
// =============================================================================
//! Matches of rules that are not for malware. They are counted and shown apart: never part of the detected
//! or suspicious files or of the files to review, and without effect on the result and the exit code.
//! They are never silent either: a scan with nothing else says so in its first line.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::model::{FileResult, FindingClass};

/// Heading of the section in text and HTML.
pub const HEADING: &str = "Other findings";
/// What the section says about itself.
pub const ABOUT: &str = "Matches of rules for possibly unwanted programs, vulnerable versions or spam. They are no detection of \
                         malware and change neither the result nor the exit code. Such a rule can still be the only one that knows \
                         a harmful file: look at each file.";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ClassCount {
    /// Files with a match of this class. A file with two classes counts in both.
    pub files: u64,
    pub findings: u64,
}

/// `counts.other_findings` of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtherFindings {
    /// Files with any other finding, each once, whatever their verdict is.
    pub files: u64,
    pub findings: u64,
    /// Every class of [`FindingClass::OTHER`], zeros included.
    pub by_class: BTreeMap<FindingClass, ClassCount>,
}

impl Default for OtherFindings {
    fn default() -> Self {
        OtherFindings { files: 0, findings: 0, by_class: FindingClass::OTHER.into_iter().map(|c| (c, ClassCount::default())).collect() }
    }
}

impl OtherFindings {
    pub fn add(&mut self, f: &FileResult) {
        if f.other_findings.is_empty() {
            return;
        }
        self.files += 1;
        self.findings += f.other_findings.len() as u64;
        for (class, n) in &mut self.by_class {
            let here = f.other_findings.iter().filter(|x| x.class == *class).count() as u64;
            n.findings += here;
            n.files += u64::from(here > 0);
        }
    }

    /// None: a report of a version that did not tell them from detections.
    pub fn from_report(v: &Value) -> Option<Self> {
        let o = &v["counts"]["other_findings"];
        let n = |x: &Value| x.as_u64().unwrap_or(0);
        let class = |c: FindingClass| {
            let x = &o["by_class"][c.name()];
            (c, ClassCount { files: n(&x["files"]), findings: n(&x["findings"]) })
        };
        o.is_object().then(|| OtherFindings {
            files: n(&o["files"]),
            findings: n(&o["findings"]),
            by_class: FindingClass::OTHER.into_iter().map(class).collect(),
        })
    }

    /// `2 files with other findings`.
    pub fn files_text(&self) -> String {
        format!("{} {} with other findings", self.files, if self.files == 1 { "file" } else { "files" })
    }

    /// The files of each class that there is.
    pub fn classes_text(&self) -> String {
        let v: Vec<String> =
            self.by_class.iter().filter(|(_, n)| n.files > 0).map(|(c, n)| format!("{}: {}", c.label(), n.files)).collect();
        v.join(", ")
    }
}

/// What a scan without a malware match says first. None: there is no other finding, so nothing has to be added.
pub fn first_words(files: u64) -> Option<String> {
    let o = OtherFindings { files, ..Default::default() };
    (files > 0).then(|| format!("No malware match. {}, please review.", o.files_text()))
}

/// What a scan with the EICAR test file and nothing for malware says about the rest. None: not known.
pub fn beside_a_test_file(files: Option<u64>) -> String {
    match files {
        None => "no malware rule matched anything else".into(),
        Some(0) => "no rule matched anything else".into(),
        Some(files) => {
            format!("no malware rule matched anything else; {}, please review", OtherFindings { files, ..Default::default() }.files_text())
        }
    }
}

/// The file entries of a report with other findings, whatever their verdict is.
pub fn entries(v: &Value) -> impl Iterator<Item = &Value> {
    v["files"].as_array().into_iter().flatten().filter(|f| f["other_findings"].as_array().is_some_and(|x| !x.is_empty()))
}

/// The class of a finding of a report, for people.
pub fn class_label(finding: &Value) -> &'static str {
    FindingClass::of_category(finding["class"].as_str()).label()
}

/// The status of a file that is listed for its other findings.
pub fn status(f: &Value) -> &'static str {
    match f["verdict"].as_str() {
        Some("DETECTED") => "DETECTED (see the detected files)",
        Some("SUSPICIOUS") => "SUSPICIOUS (see the suspicious files)",
        Some("TEST_FILE") => "TEST FILE - EICAR (harmless)",
        Some("NO_MATCH") => "NO DETECTION",
        _ => "not checked to its end",
    }
}
