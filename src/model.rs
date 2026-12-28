// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Canonical per-file result model: independent verdict, coverage and disposition fields
// Implements: ADR-014, ADR-039, D-04
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — result-model implementation and combination-matrix tests
// Assisted-by: Claude Code (Anthropic) — fixed incomplete-reason set
// Assisted-by: Claude Code (Anthropic) — details of a detected file and rule metadata
// =============================================================================
//! Canonical per-file result model (HLD §5.2, PREFLIGHT Annex A / ADR-014).
//!
//! Detection (`Verdict`), completeness (`Coverage`) and what happened to the
//! file (`Disposition`) are independent fields. `NO_MATCH` is only ever paired
//! with `COMPLETE`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::filesystem::Identity;
use crate::filesystem::reader::Digests;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// A rule matched.
    Detected,
    /// The official EICAR test file ([`FileResult::test_file`]) and no malware rule for anything else matched.
    /// Harmless; never counted as detected.
    TestFile,
    /// No malware rule matched, and the native analysis has a strong finding ([`FileResult::suspicious`]).
    /// Never counted as detected.
    Suspicious,
    NoMatch,
    NotEvaluated,
}

/// The detection status of a file in words: every file has exactly one. It is derived from the
/// verdict, the disposition and the coverage, whose machine values stay as they are. It is a
/// dimension of its own: what a file is compared with (an official release, for example) never
/// changes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DetectionStatus {
    Detected,
    Suspicious,
    /// The EICAR test file and nothing else: harmless.
    TestFile,
    /// Fully checked, nothing found. Not a proof that the file is harmless.
    NoDetection,
    /// Left out, or not checked to its end, so nothing can be said about it.
    NotScanned,
    /// It could not be read.
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Coverage {
    Complete,
    Partial,
    NotScanned,
    /// A recognised container (compressed stream or archive) whose members were not
    /// unpacked: its outer bytes were fully scanned. Not a failure and not PARTIAL; a
    /// separate, counted category (reason `container_not_unpacked` names the format).
    NotUnpacked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Disposition {
    Scanned,
    Skipped,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Hash,
    Pattern,
    Yara,
}

/// The normalised view of a file in which a rule matched; the rule was written for that view,
/// and the matched text need not occur in the file byte for byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentView {
    NormalizedText,
    NormalizedHtml,
}

impl ContentView {
    /// For people.
    pub fn label(self) -> &'static str {
        match self {
            ContentView::NormalizedText => "normalized text",
            ContentView::NormalizedHtml => "normalized html",
        }
    }
}

/// Why coverage is not complete, or why a file was skipped / failed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// File larger than the bounded body buffer (D-04): body engines not run.
    SizeLimit,
    /// File identity/metadata changed between discovery, open and end of read.
    ChangedDuringScan,
    PermissionDenied,
    IoError(String),
    YaraTimeout,
    /// Body-signature verification exceeded the per-file work budget.
    MatchBudget,
    /// A whole-file digest that a hash rule needs was not finished (cancellation or
    /// deadline): hash rules were not evaluated for this file.
    HashIncomplete,
    /// Accompanies `HashIncomplete`: the zeros of the file's holes would have exceeded the
    /// sparse-file hole budget (based on the data actually read, never the declared size).
    SparseHoleBudget,
    /// The time limit of the scan passed while this file was being read; with
    /// `HashIncomplete`. Files that were not reached have no result: the scan is interrupted.
    DeadlineReached,
    /// Work on this file took longer than the limit for one file (elapsed time without the
    /// time spent waiting for the resource governor).
    StalledTimeout,
    /// A limit of the work on one file or on the scan was reached (named by the detail, for
    /// example `cpu_ms`): the file was not, or not completely, examined.
    AdapterBudget(String),
    YaraError(String),
    /// The scan was stopped, or its deadline passed, while the content rules ran on this file: not
    /// all of them were applied.
    ContentIncomplete,
    /// The analysis of the PHP code of this file did not reach its end; the detail names the limit
    /// (`intel::php::LIMIT_NAMES`). What comes after that place was not looked at.
    PhpAnalysisIncomplete(String),
    /// A container format (compressed stream or archive, named by its magic bytes) whose
    /// members were not unpacked; only the outer bytes were inspected. Alone it gives
    /// coverage NOT_UNPACKED, never PARTIAL, and never makes the scan INCOMPLETE.
    ContainerNotUnpacked(String),
    /// Policy skips (explicit, not incomplete coverage).
    Symlink,
    NotRegularFile(String),
    OtherMount,
    /// A rule file of this installation, recognised by its exact content (SHA-256), that its own
    /// rules match. A changed copy is an ordinary file.
    OwnRuleFile,
    /// A pseudo filesystem (named by its type, e.g. `proc`) met below a root: kernel
    /// interfaces, not stored files. Never entered, also when mounts are crossed.
    PseudoFilesystem(String),
    /// A network file system (named by its type, e.g. `nfs`) met below a root while mounts are crossed. It is scanned only when a
    /// root lies on it (ADR-073).
    NetworkFilesystem(String),
}

impl Reason {
    /// A policy exclusion: the object lies outside what the scan policy examines (symlinks
    /// are never followed below a root, only regular files are read, other mounts are not
    /// crossed unless requested, pseudo and network filesystems never). Counted and listed, never a failure.
    pub fn is_policy_exclusion(&self) -> bool {
        matches!(
            self,
            Reason::Symlink
                | Reason::NotRegularFile(_)
                | Reason::OtherMount
                | Reason::PseudoFilesystem(_)
                | Reason::NetworkFilesystem(_)
                | Reason::OwnRuleFile
        )
    }

    /// Whether this reason makes a scanned file PARTIAL (and the scan result INCOMPLETE when
    /// nothing is detected). Policy exclusions and not-unpacked containers do not: both are
    /// reported in their own category.
    pub fn counts_as_incomplete(&self) -> bool {
        !self.is_policy_exclusion() && self.container_format().is_none()
    }

    /// The format of a not-unpacked container, if this is `container_not_unpacked`.
    pub fn container_format(&self) -> Option<&str> {
        match self {
            Reason::ContainerNotUnpacked(f) => Some(f),
            _ => None,
        }
    }

    /// Key of this reason in the per-reason incomplete counts (one of [`INCOMPLETE_REASONS`],
    /// the same name as in `counts.by_reason`), or `None` for a reason that does not make a
    /// file incomplete (policy exclusions, not-unpacked containers).
    pub fn incomplete_key(&self) -> Option<&'static str> {
        match self {
            Reason::SizeLimit => Some("size_limit"),
            Reason::ChangedDuringScan => Some("changed_during_scan"),
            Reason::PermissionDenied => Some("permission_denied"),
            Reason::IoError(_) => Some("io_error"),
            Reason::YaraTimeout => Some("yara_timeout"),
            Reason::MatchBudget => Some("match_budget"),
            Reason::HashIncomplete => Some("hash_incomplete"),
            Reason::SparseHoleBudget => Some("sparse_hole_budget"),
            Reason::DeadlineReached => Some("deadline_reached"),
            Reason::StalledTimeout => Some("stalled_timeout"),
            Reason::AdapterBudget(_) => Some("adapter_budget"),
            Reason::YaraError(_) => Some("yara_error"),
            Reason::ContentIncomplete => Some("content_incomplete"),
            Reason::PhpAnalysisIncomplete(_) => Some("php_analysis_incomplete"),
            Reason::ContainerNotUnpacked(_)
            | Reason::Symlink
            | Reason::NotRegularFile(_)
            | Reason::OtherMount
            | Reason::PseudoFilesystem(_)
            | Reason::NetworkFilesystem(_)
            | Reason::OwnRuleFile => None,
        }
    }
}

/// The fixed set of incomplete reasons (report `counts.incomplete_by_reason`, scan records,
/// health comparison, metric label `reason`). Bounded: adding a reason is a code change.
pub const INCOMPLETE_REASONS: &[&str] = &[
    "size_limit",
    "changed_during_scan",
    "permission_denied",
    "io_error",
    "yara_timeout",
    "match_budget",
    "hash_incomplete",
    "sparse_hole_budget",
    "deadline_reached",
    "stalled_timeout",
    "adapter_budget",
    "yara_error",
    "content_incomplete",
    "php_analysis_incomplete",
];

/// What a match of a rule means. It comes only from the definition of the provider: the category of the rule's database,
/// and in a database for malware the provider's own word in the name of the rule (`rule_names`). Anything that is not
/// known there counts as malware, so a gap hides nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingClass {
    #[default]
    Malware,
    Pua,
    Vulnerability,
    /// One database with both kinds of rules, which it does not tell apart.
    PuaOrVulnerability,
    Spam,
}

impl FindingClass {
    /// The classes that are no detection ([`FileResult::other_findings`]).
    pub const OTHER: [FindingClass; 4] =
        [FindingClass::Pua, FindingClass::Vulnerability, FindingClass::PuaOrVulnerability, FindingClass::Spam];

    pub fn of_category(category: Option<&str>) -> Self {
        Self::OTHER.into_iter().find(|c| Some(c.name()) == category).unwrap_or_default()
    }

    pub const ALL: [FindingClass; 5] =
        [FindingClass::Malware, FindingClass::Pua, FindingClass::Vulnerability, FindingClass::PuaOrVulnerability, FindingClass::Spam];

    /// For machines: the value in JSON and the category of a database.
    pub fn name(self) -> &'static str {
        match self {
            FindingClass::Malware => "malware",
            FindingClass::Pua => "pua",
            FindingClass::Vulnerability => "vulnerability",
            FindingClass::PuaOrVulnerability => "pua_or_vulnerability",
            FindingClass::Spam => "spam",
        }
    }

    /// For people.
    pub fn label(self) -> &'static str {
        match self {
            FindingClass::Malware => "malware",
            FindingClass::Pua => "possibly unwanted program",
            FindingClass::Vulnerability => "vulnerable version",
            FindingClass::PuaOrVulnerability => "possibly unwanted program or vulnerable version",
            FindingClass::Spam => "spam",
        }
    }

    pub fn is_malware(&self) -> bool {
        *self == FindingClass::Malware
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Finding {
    pub engine: Engine,
    /// Stable provenance: `<source-file>:<line>:<name>` (or YARA `namespace:rule`).
    pub rule_id: String,
    pub rule_name: String,
    pub source: String,
    pub provider: String,
    /// Author named by the rule itself (YARA metadata); some rule licences require it in every match message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Severity, confidence and score exactly as the rule itself declares them (the keys of
    /// [`RULE_METADATA_KEYS`]); empty when it declares none. Never derived or translated.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rule_metadata: BTreeMap<String, String>,
    /// Set if the rule matched a normalised view and not the bytes of the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_view: Option<ContentView>,
    /// Written only if it is not malware.
    #[serde(default, skip_serializing_if = "FindingClass::is_malware")]
    pub class: FindingClass,
}

/// Metadata keys of a rule that are reported with its finding.
pub const RULE_METADATA_KEYS: &[&str] = &["confidence", "score", "severity"];

/// The kind of native evidence behind a SUSPICIOUS file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Data from outside is followed through the PHP code to a place that runs it.
    PhpDataFlow,
}

impl Evidence {
    /// For people.
    pub fn label(self) -> &'static str {
        match self {
            Evidence::PhpDataFlow => "PHP data flow",
        }
    }
}

/// One strong finding of the native analysis. It is no rule match and names no known malware.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Suspicion {
    pub evidence: Evidence,
    pub structure: crate::intel::php::Structure,
    pub line: u64,
    /// Line where the data comes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_line: Option<u64>,
    pub reason: &'static str,
}

/// What an administrator needs to know about a detected or suspicious file. Only these files have
/// it: the digests of other files are never reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileDetails {
    pub owner: Owner,
    /// Modification time (UTC, RFC 3339); null when it cannot be represented.
    pub modified_at: Option<String>,
    /// SHA-256 of the whole file; null when it was not computed (a file over the body limit
    /// that no SHA-256 rule needed, or a cached result without a stored digest).
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
    /// Name in the local user database of this host; null when the uid is not in it.
    pub user: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileResult {
    pub path: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub path_lossy: bool,
    /// The exact bytes of a path that is not valid UTF-8, so that two paths with the same lossy
    /// text stay distinguishable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
    pub size: u64,
    pub disposition: Disposition,
    pub verdict: Verdict,
    pub coverage: Coverage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<Reason>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    /// Matches of rules that are not for malware. They change neither the verdict nor the exit code.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_findings: Vec<Finding>,
    /// Set for the official EICAR test file, also when another rule matched and the file is detected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_file: Option<Box<TestFile>>,
    /// Strong findings of the native analysis. A file with a rule match has them too, as further
    /// evidence, and stays DETECTED.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suspicious: Vec<Suspicion>,
    /// Present for detected and suspicious files and files with other findings only (fields `owner`, `modified_at`, `sha256` of the file).
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<FileDetails>>,
    #[serde(skip)]
    pub bytes_read: u64,
    /// Bytes each engine actually inspected (metrics only, ADR-039).
    #[serde(skip)]
    pub inspected: Inspected,
    /// Whether this result was produced from the incremental cache.
    #[serde(skip_serializing_if = "CacheUse::is_none")]
    pub cache: CacheUse,
    /// New cache record to store (COMPLETE results of a fresh scan only).
    #[serde(skip)]
    pub cache_put: Option<Box<CacheRecord>>,
    /// What was observed about the place and the name of the file (`--observations`).
    #[serde(skip)]
    pub context: crate::intel::context::Context,
    /// What was found in the PHP code of the file. Set with [`FileResult::set_php`].
    #[serde(skip)]
    pub php: crate::intel::php::Php,
    /// Raw path bytes (cache key; also correct for non-UTF-8 names).
    #[serde(skip)]
    pub path_bytes: Vec<u8>,
    /// Active rules need a normalised view, and it is not known that this scan built one for the
    /// file. Never set for an empty file: it has no content that such rules could miss.
    #[serde(skip)]
    pub view_missing: bool,
}

/// What an analysis that needs every path keeps of a result: the CMS comparison and the duplicates.
#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path_bytes: Vec<u8>,
    pub size: u64,
    pub disposition: Disposition,
    pub status: DetectionStatus,
    pub reasons: Vec<Reason>,
}

impl FileEntry {
    pub fn of(r: &FileResult) -> Self {
        FileEntry {
            path_bytes: r.path_bytes.clone(),
            size: r.size,
            disposition: r.disposition,
            status: r.detection_status(),
            reasons: r.reasons.clone(),
        }
    }

    /// See [`FileResult::needs_review`].
    pub fn needs_review(&self) -> bool {
        matches!(self.status, DetectionStatus::Detected | DetectionStatus::Suspicious)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheUse {
    /// Scanned (no cached result used).
    #[default]
    None,
    /// Unchanged file and unchanged rule components: cached result reused, file not read.
    Hit,
    /// Unchanged file, only hash rules changed: hash rules re-evaluated from stored digests,
    /// body/YARA results reused, file not read.
    HashReevaluated,
}

impl CacheUse {
    pub fn is_none(&self) -> bool {
        *self == CacheUse::None
    }
}

/// Incremental-cache record (see `engine::cache`).
#[derive(Debug, Clone)]
pub struct CacheRecord {
    pub ident: Identity,
    pub digests: Digests,
    pub findings: Vec<Finding>,
    /// Container format of a NOT_UNPACKED result (deterministic for the same identity and
    /// fingerprints, so it is cached with the result).
    pub not_unpacked: Option<String>,
    /// Result of the PHP analysis; None if it did not run.
    pub php: Option<crate::intel::php::Stored>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Inspected {
    /// Bytes fed to the hashers (data read plus hole zeros), counted once per byte.
    pub hash: u64,
    /// Bytes fed to each hash algorithm; a digest reused from the cache counts zero.
    pub hash_by_algorithm: crate::filesystem::reader::HashedBytes,
    pub pattern: u64,
    pub yara: u64,
    /// Zero bytes fed for holes of sparse files (not read from disk).
    pub hole_zeros: u64,
}

/// A harmless file that exists to test scanners. It is content, never a rule match: no provider gets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestFile {
    pub name: &'static str,
    /// Rules that name this same test file. They are not findings and not counted for their provider.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recognised_by: Vec<Finding>,
}

/// Name of the EICAR test file in every output.
pub const EICAR: &str = "EICAR";
/// What people read for it.
pub const TEST_FILE_LABEL: &str = "TEST FILE - EICAR";

/// The 68 characters of the EICAR test file, made at run time: neither the source nor the program
/// may contain them in one piece, or other scanners report them.
pub fn eicar_text() -> [u8; 68] {
    // Every byte is stored with its lowest bit inverted.
    const STORED: &[u8; 68] = br##"Y4N Q$A@QZ5]Q[Y45)Q_(6BB(6|%DHB@S,RU@OE@SE,@OUHWHSTR,UDRU,GHMD %I*I+"##;
    std::hint::black_box(STORED).map(|b| b ^ 1)
}

/// Whether `content` is the official EICAR test file: it starts with the 68 characters, is at most
/// 128 bytes long, and only space, tab, LF, CR and Ctrl-Z follow (definition of eicar.org).
pub fn is_eicar(content: &[u8]) -> bool {
    (68..=128).contains(&content.len())
        && content[..68] == eicar_text()
        && content[68..].iter().all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x1a))
}

/// Lower-case hexadecimal.
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

impl FileResult {
    /// Build a result and enforce the Annex A combination rules. `findings` are the matches of all
    /// rules; only those for malware make the file DETECTED.
    /// (Single constructor on purpose: every result goes through the same invariant check.)
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path: String,
        path_lossy: bool,
        size: u64,
        disposition: Disposition,
        mut reasons: Vec<Reason>,
        mut findings: Vec<Finding>,
        incomplete: bool,
        bytes_read: u64,
    ) -> Self {
        findings.sort();
        findings.dedup();
        reasons.sort();
        reasons.dedup();
        let (findings, other_findings): (Vec<_>, Vec<_>) = findings.into_iter().partition(|f| f.class.is_malware());
        let detected = !findings.is_empty();
        // Only reasons that count as incomplete make a scanned file PARTIAL; an unpacked
        // container alone is NOT_UNPACKED (its outer bytes were fully scanned).
        let incomplete = incomplete && (reasons.is_empty() || reasons.iter().any(Reason::counts_as_incomplete));
        let not_unpacked = reasons.iter().any(|r| r.container_format().is_some());
        let (verdict, coverage) = match disposition {
            Disposition::Skipped => (Verdict::NotEvaluated, Coverage::NotScanned),
            Disposition::Error if detected => (Verdict::Detected, Coverage::Partial),
            Disposition::Error if bytes_read > 0 => (Verdict::NotEvaluated, Coverage::Partial),
            Disposition::Error => (Verdict::NotEvaluated, Coverage::NotScanned),
            Disposition::Scanned => match (detected, incomplete) {
                (true, false) if not_unpacked => (Verdict::Detected, Coverage::NotUnpacked),
                (true, false) => (Verdict::Detected, Coverage::Complete),
                (true, true) => (Verdict::Detected, Coverage::Partial),
                // NO_MATCH is only ever paired with COMPLETE: the members were not inspected.
                (false, false) if not_unpacked => (Verdict::NotEvaluated, Coverage::NotUnpacked),
                (false, false) => (Verdict::NoMatch, Coverage::Complete),
                // NO_MATCH + PARTIAL is forbidden (Annex A).
                (false, true) => (Verdict::NotEvaluated, Coverage::Partial),
            },
        };
        FileResult {
            path,
            path_lossy,
            path_hex: None,
            size,
            disposition,
            verdict,
            coverage,
            reasons,
            findings,
            other_findings,
            test_file: None,
            suspicious: Vec::new(),
            details: None,
            bytes_read,
            inspected: Inspected::default(),
            cache: CacheUse::None,
            cache_put: None,
            context: Default::default(),
            php: Default::default(),
            path_bytes: Vec::new(),
            view_missing: false,
        }
    }

    /// Mark this file as the EICAR test file. Its content is known to the last byte, so a rule with
    /// EICAR in its name recognised the same thing: it is listed there and is no finding. Any other
    /// rule match stays a finding, and the file stays detected.
    pub fn set_eicar(&mut self) {
        let names_it = |f: &Finding| f.rule_name.to_ascii_lowercase().contains("eicar");
        let (mut same, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.findings).into_iter().partition(names_it);
        self.findings = rest;
        // The class of such a rule does not matter; an other finding of another rule stays one.
        let (also, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.other_findings).into_iter().partition(names_it);
        self.other_findings = rest;
        same.extend(also);
        if self.findings.is_empty() && self.suspicious.is_empty() {
            self.verdict = Verdict::TestFile;
        }
        self.test_file = Some(Box::new(TestFile { name: EICAR, recognised_by: same }));
    }

    /// Attach the result of the PHP analysis. A strong finding makes the file SUSPICIOUS, whatever
    /// its coverage; a rule match keeps precedence.
    pub fn set_php(&mut self, php: crate::intel::php::Php) {
        self.suspicious = php.suspicions();
        if !self.suspicious.is_empty() && self.verdict != Verdict::Detected && self.disposition != Disposition::Skipped {
            self.verdict = Verdict::Suspicious;
        }
        self.php = php;
    }

    pub fn detection_status(&self) -> DetectionStatus {
        match (self.verdict, self.disposition) {
            (Verdict::Detected, _) => DetectionStatus::Detected,
            (Verdict::Suspicious, _) => DetectionStatus::Suspicious,
            (Verdict::TestFile, _) => DetectionStatus::TestFile,
            (Verdict::NoMatch, _) => DetectionStatus::NoDetection,
            (Verdict::NotEvaluated, Disposition::Error) => DetectionStatus::Error,
            (Verdict::NotEvaluated, _) => DetectionStatus::NotScanned,
        }
    }

    /// Someone has to look at this file: a rule matched or the analysis has a strong finding.
    pub fn needs_review(&self) -> bool {
        matches!(self.verdict, Verdict::Detected | Verdict::Suspicious)
    }

    /// Listed in the report with its details: to review, or with other findings.
    pub fn is_reported(&self) -> bool {
        self.needs_review() || !self.other_findings.is_empty()
    }

    /// The scan report can name this file or say something about it. Every other result is one of a number
    /// of files there.
    pub fn is_named(&self) -> bool {
        use crate::intel::{context::Context, php::Php};
        self.is_reported()
            || self.test_file.is_some()
            || self.is_incomplete()
            || matches!(self.context, Context::Observed(_))
            || matches!(self.php, Php::Found(_))
    }

    /// The matches of all rules, as given to [`FileResult::new`].
    pub fn all_findings(&self) -> Vec<Finding> {
        self.findings.iter().chain(&self.other_findings).cloned().collect()
    }

    /// Attach the exact path.
    pub fn set_path(&mut self, bytes: &[u8]) {
        self.path_bytes = bytes.to_vec();
        self.path_hex = self.path_lossy.then(|| hex(bytes));
    }

    /// True if this file counts against completeness (exit code 2 when nothing is detected or suspicious).
    /// NOT_UNPACKED (a container that was not unpacked) is a separate category, not incompleteness.
    pub fn is_incomplete(&self) -> bool {
        self.disposition == Disposition::Error || (self.disposition == Disposition::Scanned && self.coverage == Coverage::Partial)
    }

    /// Format of the not-unpacked container, for a NOT_UNPACKED result (or a PARTIAL one that is
    /// also a not-unpacked container).
    pub fn container_format(&self) -> Option<&str> {
        self.reasons.iter().find_map(Reason::container_format)
    }
}
