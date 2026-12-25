// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PHP analysis: structures and their level, limits, the cached result and the report block
// Implements: ADR-014, ADR-072, SEC-001, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — structures, limits, report and unit tests
// =============================================================================
//! What the code of a PHP file does with data from outside (off with `scan --no-php-analysis`).
//!
//! **Rule: the level of a structure decides what it does, and it is set in one place**
//! ([`Structure::level`]). A *suspicious* structure makes the file SUSPICIOUS and the exit code 1. An
//! *informational* one changes neither the verdict nor the exit code: honest software has it too. No
//! structure is ever a rule match, so none makes a file DETECTED.
//!
//! [`examine`] runs in the scan worker on the bytes the scan has already read. Nothing is executed and
//! nothing else is opened. [`flow`] reads the tokens of [`token`] once and follows the data within one
//! function. The work, the nesting and all that is kept are bounded by [`LIMITS`]. When one of them is
//! reached, the file says so: what was found stays, and the file is PARTIAL
//! (`php_analysis_incomplete`), so nobody can take the rest for examined.
//!
//! **Rule: a result that depends on this analysis is cached with [`ANALYSIS_VERSION`].** A record
//! without it, or of another version, is no answer: the file is read again. Raise the version with
//! every change that can find more, less or something else.

mod flow;
mod token;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::context::PHP_EXTENSIONS;
use crate::intel::duplicates::PathName;
use crate::model::{CacheUse, Disposition, Evidence, FileResult, Suspicion};
use crate::signatures::normalize::looks_like_text;
use token::{Meter, Poll, first_tag};

/// The explanation at the top of the block.
pub const NOTE: &str = "A structure in PHP code is not a rule match, and legitimate software can contain it. The level 'suspicious' \
     makes the file SUSPICIOUS (exit code 1); the level 'informational' changes neither the result nor the exit code. \
     A file without a structure is not proven harmless";

/// Version of what the analysis finds, stored with every cached result.
pub const ANALYSIS_VERSION: u32 = 2;

/// Memory that the analysis adds to one scan worker at most, for the memory budget of a scan: 4096
/// variables with 256 bytes each, their names and records. The test of the peak memory holds it.
pub const MEMORY_PER_WORKER: u64 = 4 << 20;

/// Bounds of the work on one file and of the report.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes of a file that are looked at.
    pub input: usize,
    /// Tokens of a file.
    pub tokens: usize,
    /// Expressions and functions inside one another.
    pub nesting: usize,
    /// Blocks in braces inside one another in one function.
    pub blocks: usize,
    /// Longest constant text that is followed. Longer texts are not a function name.
    pub text: usize,
    /// Bytes of text put together or decoded, for the whole file.
    pub built: usize,
    /// Decoders applied to one constant text one after the other.
    pub decoders: usize,
    /// Variables whose content is known, with their values before the open blocks.
    pub variables: usize,
    /// Functions of the file that decode.
    pub own_decoders: usize,
    /// Work per byte of the file. Reading needs less for every content.
    pub work_per_byte: u64,
    /// Structures kept per file.
    pub per_file: usize,
    /// Files listed in the report.
    pub files: usize,
    /// Files listed whose analysis is incomplete.
    pub incomplete: usize,
}

pub const LIMITS: Limits = Limits {
    input: 4 << 20,
    tokens: 1_000_000,
    nesting: 100,
    blocks: 100,
    text: 256,
    built: 8 << 20,
    decoders: 3,
    variables: 4096,
    own_decoders: 64,
    work_per_byte: 8,
    per_file: 16,
    files: 1000,
    incomplete: 100,
};

/// Why the analysis of a file ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limit {
    Input,
    Tokens,
    Nesting,
    Strings,
    Names,
    Work,
    Time,
    Stopped,
    Unterminated,
}

/// Every limit with its stable name and what it says.
pub const LIMIT_NAMES: &[(Limit, &str, &str)] = &[
    (Limit::Input, "input", "the file is too large"),
    (Limit::Tokens, "tokens", "the file has too many tokens"),
    (Limit::Nesting, "nesting", "the code is nested too deeply"),
    (Limit::Strings, "strings", "too much text is put together or decoded"),
    (Limit::Names, "names", "the file has too many variables or functions"),
    (Limit::Work, "work", "the file needs too much work"),
    (Limit::Time, "time", "the processing time of the file is used up"),
    (Limit::Stopped, "stopped", "the scan was stopped"),
    (Limit::Unterminated, "unterminated", "a string or a comment does not end"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Structure {
    RequestDataReachesExecution,
    RequestDataReachesInclude,
    RequestValueCalledAsFunction,
    DecodedDataReachesExecution,
    RemoteContentReachesExecution,
    FunctionNameBuiltFromPieces,
    ZipContentReachesExecution,
    VariableZipContentReachesExecution,
    PharContentReachesExecution,
    EncodedPathReachesInclude,
    UnusualFileReachesInclude,
}

/// What a structure means for the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// The file is SUSPICIOUS.
    Suspicious,
    /// Named in the report only.
    Informational,
}

impl Structure {
    /// Suspicious are the three structures in which data from outside, or data that was made
    /// unreadable, is run, and two ways to keep the code that runs out of sight: inside a ZIP archive
    /// that the file names, and in a file whose path is encoded. Installers open a ZIP archive that they
    /// are given, so an archive whose name is not in the file is informational. No match arm for "the rest": a new structure needs a
    /// decision here, by what was measured on honest software.
    pub fn level(self) -> Level {
        match self {
            Structure::RequestDataReachesExecution
            | Structure::DecodedDataReachesExecution
            | Structure::RemoteContentReachesExecution
            | Structure::ZipContentReachesExecution
            | Structure::EncodedPathReachesInclude => Level::Suspicious,
            Structure::RequestDataReachesInclude
            | Structure::RequestValueCalledAsFunction
            | Structure::FunctionNameBuiltFromPieces
            | Structure::VariableZipContentReachesExecution
            | Structure::PharContentReachesExecution
            | Structure::UnusualFileReachesInclude => Level::Informational,
        }
    }
}

/// Every structure with its stable name and the reason in plain words.
pub const STRUCTURES: &[(Structure, &str, &str)] = &[
    (
        Structure::RequestDataReachesExecution,
        "request_data_reaches_execution",
        "Data from the web request is run as PHP code or as a command",
    ),
    (Structure::RequestDataReachesInclude, "request_data_reaches_include", "Data from the web request decides which file is included"),
    (Structure::RequestValueCalledAsFunction, "request_value_called_as_function", "A value from the web request is called as a function"),
    (Structure::DecodedDataReachesExecution, "decoded_data_reaches_execution", "Data is decoded and then run as PHP code or as a command"),
    (
        Structure::RemoteContentReachesExecution,
        "remote_content_reaches_execution",
        "Content from another server is run as PHP code or as a command",
    ),
    (
        Structure::FunctionNameBuiltFromPieces,
        "function_name_built_from_pieces",
        "The name of a function that decodes or runs code is put together from pieces or hidden, and then called",
    ),
    (Structure::ZipContentReachesExecution, "zip_content_reaches_execution", "Code from inside a ZIP archive (zip://) is included or run"),
    (
        Structure::VariableZipContentReachesExecution,
        "variable_zip_content_reaches_execution",
        "Code from inside a ZIP archive (zip://) that the file does not name is included or run",
    ),
    (
        Structure::PharContentReachesExecution,
        "phar_content_reaches_execution",
        "Code from inside a PHP archive (phar://) is included or run",
    ),
    (
        Structure::EncodedPathReachesInclude,
        "encoded_path_reaches_include",
        "The path of an included file is written in encoded form, so that a reader does not see it",
    ),
    (
        Structure::UnusualFileReachesInclude,
        "unusual_file_reaches_include",
        "A hidden file, or a file that is no code by its name, is included as PHP code",
    ),
];

/// One structure in a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Observation {
    pub line: u64,
    pub structure: Structure,
    pub level: Level,
    /// Line where the data comes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_line: Option<u64>,
    pub reason: &'static str,
}

/// What the scan worker found out about one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Php {
    /// Not looked at: the analysis is off, the content was not read completely, or the file
    /// changed meanwhile.
    #[default]
    NotExamined,
    /// There is no PHP opening tag.
    NoCode,
    Nothing,
    Found(Box<Facts>),
}

impl Php {
    /// The strong findings, in line order.
    pub fn suspicions(&self) -> Vec<Suspicion> {
        let Php::Found(f) = self else { return Vec::new() };
        let strong = f.observations.iter().filter(|o| o.level == Level::Suspicious);
        strong
            .map(|o| Suspicion {
                evidence: Evidence::PhpDataFlow,
                structure: o.structure,
                line: o.line,
                source_line: o.source_line,
                reason: o.reason,
            })
            .collect()
    }

    /// The limit that ended the analysis of the file at `path` early, by its stable name. None also
    /// for a text that only quotes PHP code ([`Facts::is_document`]).
    pub fn incomplete(&self, path: &[u8]) -> Option<&'static str> {
        let Php::Found(f) = self else { return None };
        let limit = f.limit.filter(|_| !f.is_document(path))?;
        LIMIT_NAMES.iter().find(|(l, ..)| *l == limit).map(|(_, name, _)| *name)
    }

    /// For the incremental cache; None if the file was not examined.
    pub fn stored(&self) -> Option<Stored> {
        let facts = match self {
            Php::NotExamined => return None,
            Php::NoCode | Php::Nothing => None,
            Php::Found(f) => Some(StoredFacts {
                observations: f.observations.iter().map(|o| (o.line, o.structure, o.source_line)).collect(),
                more: f.more,
                limit: f.limit,
                starts_as_php: f.starts_as_php,
            }),
        };
        Some(Stored { version: ANALYSIS_VERSION, code: *self != Php::NoCode, facts })
    }
}

/// The result of the analysis as the incremental cache keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored {
    version: u32,
    /// The file has PHP code.
    code: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    facts: Option<StoredFacts>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredFacts {
    /// Line, structure, line of the data.
    observations: Vec<(u64, Structure, Option<u64>)>,
    more: u32,
    limit: Option<Limit>,
    starts_as_php: bool,
}

impl Stored {
    /// The result, or None if another version of the analysis made it.
    pub fn restore(&self) -> Option<Php> {
        if self.version != ANALYSIS_VERSION {
            return None;
        }
        Some(match &self.facts {
            None if self.code => Php::Nothing,
            None => Php::NoCode,
            Some(f) => Php::Found(Box::new(Facts {
                observations: f.observations.iter().map(|(line, s, from)| observation(*line, *s, *from)).collect(),
                more: f.more,
                limit: f.limit,
                starts_as_php: f.starts_as_php,
            })),
        })
    }
}

fn observation(line: u64, structure: Structure, source_line: Option<u64>) -> Observation {
    let reason = STRUCTURES.iter().find(|(s, ..)| *s == structure).map_or("", |(.., r)| r);
    Observation { line, structure, level: structure.level(), source_line, reason }
}

/// Something to report: structures, an incomplete analysis, or both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// In line order.
    pub observations: Vec<Observation>,
    /// Structures over the limit per file.
    pub more: u32,
    pub limit: Option<Limit>,
    /// The content begins as PHP code, whatever the file is called.
    pub starts_as_php: bool,
}

impl Facts {
    /// A text that only quotes PHP code, such as a manual: the name is not one of a PHP file, the
    /// content does not begin as PHP code, and what follows the tag does not end as code does.
    fn is_document(&self, path: &[u8]) -> bool {
        self.limit == Some(Limit::Unterminated) && !self.starts_as_php && !named_as_php(path)
    }
}

/// The extension is one of PHP files, including those that are only included.
fn named_as_php(path: &[u8]) -> bool {
    let name = path.rsplit(|b| *b == b'/').next().unwrap_or_default();
    let mut parts = name.rsplitn(2, |b| *b == b'.');
    let extension = parts.next().unwrap_or_default();
    parts.next().is_some() && PHP_EXTENSIONS.iter().chain(&["inc"]).any(|e| extension.eq_ignore_ascii_case(e.as_bytes()))
}

/// Nothing but a byte order mark, an interpreter line and white space comes before the first tag.
fn only_a_start(before: &[u8]) -> bool {
    let text = before.strip_prefix(b"\xef\xbb\xbf").unwrap_or(before);
    let rest = if text.starts_with(b"#!") { text.iter().position(|b| *b == b'\n').and_then(|n| text.get(n..)) } else { Some(text) };
    rest.is_some_and(|r| r.trim_ascii().is_empty())
}

/// Examine the complete content of a file. `poll` is asked now and then whether to stop.
pub fn examine(body: &[u8], poll: Poll<'_>) -> Php {
    // The short tags are so short that binary data contains them by chance.
    let long = !looks_like_text(body);
    let starts_as_php = match first_tag(body, long, &mut Meter::new(u64::MAX, poll)) {
        Ok(None) => return Php::NoCode,
        Ok(Some(tag)) => only_a_start(body.get(..tag).unwrap_or_default()),
        Err(e) => return Php::Found(Box::new(Facts { observations: Vec::new(), more: 0, limit: Some(e), starts_as_php: false })),
    };
    let part = body.get(..LIMITS.input).unwrap_or(body);
    let (hits, more, limit) = flow::follow(part, long, poll);
    // Where the part ends says nothing about the file.
    let limit = if part.len() < body.len() && !matches!(limit, Some(Limit::Stopped | Limit::Time)) { Some(Limit::Input) } else { limit };
    if hits.is_empty() && limit.is_none() {
        return Php::Nothing;
    }
    Php::Found(Box::new(Facts { observations: with_lines(part, &hits), more, limit, starts_as_php }))
}

/// The hits with their lines, sorted; the same structure is named once per line.
fn with_lines(body: &[u8], hits: &[flow::Hit]) -> Vec<Observation> {
    let mut places: Vec<usize> = hits.iter().flat_map(|h| [Some(h.at), h.from]).flatten().collect();
    places.sort_unstable();
    places.dedup();
    let (mut line, mut from) = (1u64, 0);
    let mut lines = BTreeMap::new();
    for at in places {
        line += body.get(from..at).unwrap_or_default().iter().filter(|b| **b == b'\n').count() as u64;
        from = at;
        lines.insert(at, line);
    }
    let of = |at: &usize| lines.get(at).copied();
    let mut v: Vec<Observation> =
        hits.iter().map(|h| observation(of(&h.at).unwrap_or(0), h.structure, h.from.as_ref().and_then(of))).collect();
    v.sort_unstable();
    v.dedup_by_key(|o| (o.line, o.structure));
    v
}

/// The `php_analysis` block of the scan report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub note: &'static str,
    /// Every file of the scan was looked at to its end.
    pub complete: bool,
    /// Files with PHP code that were analysed, also those not to the end.
    pub files_analysed: u64,
    pub files_without_php: u64,
    /// Analysed, but not to the end: a limit was reached.
    pub files_incomplete: u64,
    /// The same per limit, zeros included.
    pub incomplete_by_limit: BTreeMap<&'static str, u64>,
    /// Analysed too, but no PHP files: other texts, such as manuals, that quote PHP code in which a
    /// string or a comment does not end. They do not make the analysis incomplete.
    pub documents_unterminated: u64,
    /// Of all files: the result of an earlier analysis was reused from the incremental cache.
    pub files_reused_from_cache: u64,
    /// Not analysed: not readable, too large, changed or stopped.
    pub files_not_fully_read: u64,
    /// Files with a structure of any level.
    pub files_observed: u64,
    /// Of these: with a suspicious structure, also those in which a rule matched too.
    pub files_with_suspicious: u64,
    /// Of these: with an informational structure.
    pub files_with_informational: u64,
    /// Files per structure, zeros included.
    pub counts: BTreeMap<&'static str, u64>,
    /// Files with a structure, in path order.
    pub files: Vec<ObservedFile>,
    pub files_omitted: u64,
    /// Files that were not analysed to the end, in path order.
    pub incomplete_files: Vec<IncompleteFile>,
    pub incomplete_files_omitted: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObservedFile {
    #[serde(flatten)]
    pub path: PathName,
    pub observations: Vec<Observation>,
    pub observations_omitted: u32,
    /// The file was not analysed to the end.
    pub incomplete: bool,
    /// A rule matched this file too.
    pub detected: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncompleteFile {
    #[serde(flatten)]
    pub path: PathName,
    pub limit: Limit,
    pub reason: &'static str,
}

/// Files by what the analysis did with them. A result without a finding need not stay in memory for the report.
#[derive(Debug, Clone, Copy, Default)]
pub struct Numbers {
    analysed: u64,
    without_php: u64,
    reused_from_cache: u64,
    not_fully_read: u64,
}

impl Numbers {
    /// Count `f`; what was found in it, if anything.
    pub fn count<'f>(&mut self, f: &'f FileResult) -> Option<&'f Facts> {
        if f.disposition == Disposition::Skipped {
            return None;
        }
        self.reused_from_cache += u64::from(f.cache != CacheUse::None && f.php != Php::NotExamined);
        match &f.php {
            Php::NotExamined => self.not_fully_read += 1,
            Php::NoCode => self.without_php += 1,
            Php::Nothing => self.analysed += 1,
            Php::Found(facts) => {
                self.analysed += 1;
                return Some(facts);
            }
        }
        None
    }
}

/// The report over the results of a scan, which must be in path order. `others`: the results that are
/// not in `files`; nothing was found in them.
pub fn report(files: &[FileResult], others: Numbers, interrupted: bool) -> Report {
    let mut r = Report {
        note: NOTE,
        complete: false,
        files_analysed: 0,
        files_without_php: 0,
        files_incomplete: 0,
        incomplete_by_limit: LIMIT_NAMES.iter().map(|(_, name, _)| (*name, 0)).collect(),
        documents_unterminated: 0,
        files_reused_from_cache: 0,
        files_not_fully_read: 0,
        files_observed: 0,
        files_with_suspicious: 0,
        files_with_informational: 0,
        counts: STRUCTURES.iter().map(|(_, name, _)| (*name, 0)).collect(),
        files: Vec::new(),
        files_omitted: 0,
        incomplete_files: Vec::new(),
        incomplete_files_omitted: 0,
    };
    let mut numbers = others;
    for f in files {
        let Some(facts) = numbers.count(f) else { continue };
        if facts.is_document(&f.path_bytes) {
            r.documents_unterminated += 1;
        } else if let Some((limit, name, reason)) = facts.limit.and_then(|l| LIMIT_NAMES.iter().find(|(x, ..)| *x == l)) {
            r.files_incomplete += 1;
            *r.incomplete_by_limit.entry(name).or_default() += 1;
            if r.incomplete_files.len() < LIMITS.incomplete {
                r.incomplete_files.push(IncompleteFile { path: PathName::new(&f.path_bytes), limit: *limit, reason });
            } else {
                r.incomplete_files_omitted += 1;
            }
        }
        if facts.observations.is_empty() {
            continue;
        }
        r.files_observed += 1;
        let has = |level| u64::from(facts.observations.iter().any(|o| o.level == level));
        r.files_with_suspicious += has(Level::Suspicious);
        r.files_with_informational += has(Level::Informational);
        for (_, name, _) in STRUCTURES.iter().filter(|(s, ..)| facts.observations.iter().any(|o| o.structure == *s)) {
            *r.counts.entry(name).or_default() += 1;
        }
        if r.files.len() < LIMITS.files {
            r.files.push(ObservedFile {
                path: PathName::new(&f.path_bytes),
                observations: facts.observations.clone(),
                observations_omitted: facts.more,
                incomplete: facts.limit.is_some(),
                detected: !f.findings.is_empty(),
            });
        } else {
            r.files_omitted += 1;
        }
    }
    r.files_analysed = numbers.analysed;
    r.files_without_php = numbers.without_php;
    r.files_reused_from_cache = numbers.reused_from_cache;
    r.files_not_fully_read = numbers.not_fully_read;
    r.complete = r.files_incomplete + r.files_not_fully_read == 0 && !interrupted;
    r
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Engine, Finding, Reason};
    use Structure::{
        DecodedDataReachesExecution as Decoded, EncodedPathReachesInclude as Encoded, FunctionNameBuiltFromPieces as Built,
        PharContentReachesExecution as Phar, RemoteContentReachesExecution as Remote, RequestDataReachesExecution as Request,
        RequestDataReachesInclude as Include, RequestValueCalledAsFunction as Called, UnusualFileReachesInclude as Unusual,
        VariableZipContentReachesExecution as AnyZip, ZipContentReachesExecution as Zip,
    };

    fn facts(body: &[u8]) -> Facts {
        match examine(body, &|| None) {
            Php::Found(f) => *f,
            Php::Nothing | Php::NoCode => Facts { observations: Vec::new(), more: 0, limit: None, starts_as_php: false },
            Php::NotExamined => panic!("not examined"),
        }
    }

    fn structures(code: &str) -> Vec<Structure> {
        let f = facts(format!("<?php\n{code}").as_bytes());
        assert_eq!(f.limit, None, "{code}");
        let mut v: Vec<_> = f.observations.iter().map(|o| o.structure).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    fn check(want: &[Structure], codes: &[&str]) {
        for code in codes {
            assert_eq!(structures(code), want, "{code}");
        }
    }

    #[test]
    fn names_are_the_serialized_names_and_all_are_listed() {
        for (s, name, _) in STRUCTURES {
            assert_eq!(serde_json::to_value(s).unwrap(), *name);
        }
        for (l, name, _) in LIMIT_NAMES {
            assert_eq!(serde_json::to_value(l).unwrap(), *name);
        }
        assert_eq!((STRUCTURES.len(), LIMIT_NAMES.len()), (Unusual as usize + 1, Limit::Unterminated as usize + 1));
    }

    #[test]
    fn request_data_that_is_executed() {
        check(
            &[Request],
            &[
                "eval($_POST['a']);",
                "@EVAL ( $_GET [ 'a' ] ) ;",
                "system($_REQUEST['a'] . ' 2>&1');",
                "$a = $_COOKIE['a']; echo shell_exec($a);",
                "$a = 'ls ' . $_GET['a']; $b = trim($a); exec($b, $out);",
                "echo `ls $_GET[a]`;",
                "passthru(\"ls {$_POST['a']}\");",
                "echo `$_GET[a]`;",
                "echo `{$_POST['a']}`;",
                "echo `${_POST['a']}`;",
                "assert(stripslashes($_REQUEST['a']));",
                "eval(file_get_contents('php://input'));",
                "eval($_SERVER['HTTP_X_A']);",
                "foreach ($_POST as $k => $v) { eval($v); }",
                "foreach ($_POST as $v) eval($v);",
                "$a = isset($_POST['a']) ? $_POST['a'] : ''; eval($a);",
                "$a = $_POST['a'] ?? 'x'; eval($a);",
                "if ($x) { $a = $_GET['a']; } else { $a = 'date'; } system($a);",
                "if ($x) $a = $_GET['a']; else $a = 'date'; system($a);",
                "function f() { $a = $_GET['a']; return popen($a, 'r'); }",
                "class A { public function f() { $a = $_GET['a']; proc_open($a, [], $p); } }",
                "$f = function () { eval($_POST['a']); };",
                "$a = $_POST['a']; $f = function () use ($a) { eval($a); };",
                "$f = fn() => eval($_POST['a']);",
                "$f = 'system'; $f($_GET['a']);",
                "'system'($_GET['a']);",
                "call_user_func('system', $_GET['a']);",
                "array_map('assert', array($_POST['a']));",
                "call_user_func_array('system', [$_POST['a']]);",
                "$a = '_POST'; eval($$a['x']);",
                "$a .= $_POST['a']; eval($a);",
                "($_GET['a'] === 'x') && eval($_POST['b']);",
                "if (md5($_POST['p']) == 'x'): eval($_POST['b']); endif;",
                "?><p><?= system($_GET['a']) ?></p>",
            ],
        );
        check(&[Request, Built], &["${'_GE' . 'T'}['f']; ('sys' . 'tem')($_GET['a']);"]);
    }

    #[test]
    fn request_data_that_is_not_executed() {
        check(
            &[],
            &[
                "echo htmlspecialchars($_GET['a']);",
                "exec('convert ' . escapeshellarg($_GET['a']));",
                "exec('kill ' . (int) $_GET['a']);",
                "exec('kill ' . intval($_GET['a']));",
                "exec('convert ' . $_FILES['a']['tmp_name']);",
                "exec(\"convert {$_FILES['a']['tmp_name']} x\");",
                "if ($_GET['a'] == 'x') { exec('date'); }",
                "exec($_GET['a'] == 'x' ? 'date' : 'ls');",
                "assert($_GET['a'] !== null);",
                "assert(isset($_GET['a']));",
                "$a = $_GET['a']; $a = 'date'; exec($a);",
                "$a = $_GET['a']; if ($x) { $a = intval($a); exec($a); }",
                "$a = $_GET['a']; function f() { exec($a); }",
                "function f() { $a = $_GET['a']; } exec($a);",
                // Methods and functions of others that only have the same name.
                "$db->exec($_GET['a']);",
                "$db?->exec($_GET['a']);",
                "DB::exec($_GET['a']);",
                "function exec($a = 1) {} class B { function eval($a) {} }",
                "new Exec($_GET['a']);",
                "My\\exec($_GET['a']);",
                "$a = array('exec' => $_GET['a']);",
                // The array as a whole is the word "Array" in a text, not the data in it.
                "echo `$_GET`;",
                "passthru(\"ls ${_POST} {$_GET}\");",
                "?>In a manual: the variables `$_GET` / `$_POST`.<?php echo 1;",
                "// Only text\n`$_GET` / :php:`$_POST` / :php:`$_SERVER`;",
                // Only text.
                "// eval($_POST['a']);",
                "echo 'eval($_POST[1]);';",
                "echo \"eval(1) $_POST[a]\";",
                "echo <<<'X'\neval($_POST['a']);\nX;",
                "?>eval($_POST['a']);",
                "__halt_compiler(); eval($_POST['a']); '",
                "exec($_SERVER['DOCUMENT_ROOT']);",
            ],
        );
    }

    #[test]
    fn request_data_that_decides_what_is_included() {
        check(
            &[Include],
            &[
                "include $_GET['a'];",
                "@require_once('pages/' . $_GET['a'] . '.php');",
                "$p = $_REQUEST['a']; include($p);",
                "$x = include \"$_GET[a].php\";",
            ],
        );
        check(
            &[],
            &[
                "include 'a.php';",
                "include __DIR__ . '/' . basename($_GET['a']) . '.php';",
                "$p = $_GET['a']; if ($p == 'x') { include 'x.php'; }",
                "$pages = ['a' => 'a.php']; include $pages[$_GET['a']];",
                "$this->include($_GET['a']);",
            ],
        );
    }

    /// JavaScript keeps PHP code in strings, and its own text in backticks. Only the content counts: a
    /// script inside the same kind of file is found.
    #[test]
    fn php_code_quoted_in_another_language() {
        let quoted = r#"write({ data: '<?php echo \"Hello\"; ?>' }); // a 5" screen
run({ code: `$_REQUEST['a'] = 'b'; f();` });"#;
        let found = |body: &str| facts(body.as_bytes()).observations.iter().map(|o| o.structure).collect::<Vec<_>>();
        assert_eq!(found(quoted), []);
        // The strings before it are no tags and change nothing.
        assert_eq!(found(&format!(r#"f("<?php\n\tdefine('A', 1);"); {quoted}"#)), []);
        for shell in
            ["<?php eval($_POST['a']); ?>", "<?php echo `$_GET[a]`;", "<?= `$_REQUEST[a]` ?>", "<?php \\eval_('x'); \\ eval($_POST['a']);"]
        {
            assert_eq!(found(&format!("var a = \"x\";\n{shell}")), [Request], "{shell}");
            assert_eq!(found(&format!(r#"f("<?php\n$a = 1;");{shell}"#)), [Request], "{shell}");
            // The error ends with its code.
            assert_eq!(found(&format!("a('<?php \\$x ?>'); {shell}")), [Request], "{shell}");
            // With short tags, the first tag is that of a string here, and the error is none.
            assert_eq!(found(&format!("<?$a=1/*<?php \\$ */; ?>{shell}")), [Request], "{shell}");
        }
        // Prose about code, with its own backticks.
        let prose = "/* Writes a `<?php return [...];` file. The value of $_GET['a'] is\n * put into `$x`. */";
        assert_eq!(found(prose), []);
        assert_eq!(found(&prose.replace("[...]", "[1]")), [Request], "without the error it is a command");
        for shell in ["<?php f(...[$a]); $f = g(...); eval($_POST['a']);", "<?php $a = '[...]'; eval($_POST['a']);"] {
            assert_eq!(found(shell), [Request], "{shell}");
        }
        assert_eq!(found("/* `<?php return [...]; ?>` */ <?php eval($_POST['a']);"), [Request]);
        assert_eq!(found("<?$a=<<<X\n<?php \\$\nX. eval($_POST['a']);"), [Request]);
    }

    #[test]
    fn code_from_an_archive() {
        check(
            &[Zip],
            &[
                "include 'zip://a.zip#a.php';",
                "@require_once('ZIP://' . __DIR__ . '/a.zip#a.txt');",
                "$f = 'a.zip'; include \"zip://$f#a\";",
                "$f = __DIR__ . '/a.png'; include \"zip://$f#a\";",
                "$f = \"$dir/a.zip\"; include 'zip://' . $f . '#' . $x;",
                "include \"zip://$dir/a.zip#$x.php\";",
                "$p = 'zi' . 'p:' . '//'; include $p . __DIR__ . '/a.gif' . '#a.png';",
                "$p = 'zip://a.zip'; $q = \"$p#a\"; include $q;",
                "include $x ? 'zip://a.zip#a' : 'a.php';",
                "include sprintf('zip://%s/a.zip#a', $dir);",
                "eval('?>' . file_get_contents('zip://a.zip#a'));",
                "$c = file_get_contents('zip://' . $dir . '/a.zip#a'); eval($c);",
            ],
        );
        // An installer looks into the package that it was given.
        check(
            &[AnyZip],
            &[
                "$r = include('zip://' . $moduleZipFile . '#' . $moduleId . '/requirements.php');",
                "$requirements = include \"zip://{$file}#app/installer/requirements.php\";",
                "include \"zip://$dir/$name.zip#a.php\";",
                "$p = 'zip://' . $f; $q = \"$p#a\"; include $q;",
                "include sprintf('zip://%s#a', $f);",
                "$c = file_get_contents('zip://' . $f); eval($c);",
            ],
        );
        let long = "a/".repeat(200);
        check(
            &[Zip],
            &[
                &format!("include 'zip://{long}a.zip#a.php';"),
                &format!("include \"zip://{long}a.zip#$x\";"),
                &format!("include 'zip://{long}' . 'a.zip#a';"),
                &format!("include \"zip://$x\\n/{long}a.zip#a\";"),
            ],
        );
        check(&[AnyZip], &[&format!("include \"zip://{long}$x\";")]);
        check(
            &[Zip, Encoded],
            &[
                r#"include_once "\x7a\x69\x70\x3a\x2f\x2f\x61\x2e\x7a\x69\x70\x23\x61";"#,
                r#"require "\172\151\160://a.zip#a";"#,
                "$p = base64_decode('emlwOi8vYS56aXAjYQ=='); include $p;",
            ],
        );
        check(&[AnyZip, Encoded], &[r#"include "\x7aip://$f";"#, "include chr(122) . 'ip://' . $f;"]);
        check(&[Phar], &["require 'phar://a.phar/vendor/autoload.php';", "include 'phar://' . __FILE__ . '/a.php';"]);
        check(
            &[],
            &[
                "echo 'zip://a.zip#a.php';",
                "$x = file_get_contents('zip://a.docx#word/document.xml'); echo $x;",
                "copy('zip://a.zip#a.txt', 'a.txt');",
                "$z->open('a.zip'); include 'a.php';",
                "$p = 'zip://a.zip#a'; $p = 'a.php'; include $p;",
                "include 'tpl/zip://a.php';",
                "// include 'zip://a.zip#a';",
                "$this->include('zip://a.zip#a');",
            ],
        );
    }

    #[test]
    fn a_path_in_encoded_form() {
        check(
            &[Encoded],
            &[
                "@include base64_decode('YS5waHA=');",
                r#"include "\x61.php";"#,
                r#"@include "/home/\141/b.php";"#,
                "$p = hex2bin('612e706870'); require_once $p;",
                "include __DIR__ . '/' . base64_decode('YS5waHA=');",
                "include chr(97) . chr(46) . 'php';",
                "include strrev('php.a');",
                "include str_rot13('n.cuc');",
                "include base64_decode('YS5' . 'waHA=');",
                "include gzinflate(base64_decode('S9QryCgAAA=='));",
                "include ('a' ^ 'b') . '.php';",
                r#"$d = "\x61"; include "$d/$x.php";"#,
            ],
        );
        check(&[Encoded, Unusual], &["@include base64_decode('L2EvYi5naWY=');"]);
        check(
            &[],
            &[
                "include 'a.php';",
                r#"include __DIR__ . "\x2f" . 'a.php';"#,
                "include dirname(__FILE__) . DIRECTORY_SEPARATOR . 'a.php';",
                "include __DIR__ . chr(47) . 'a.php';",
                r#"include "a\\b.php";"#,
                "$x = base64_decode('YS5waHA='); echo $x; include 'a.php';",
                "echo base64_decode('YS5waHA=');",
                // Not a constant: nothing here says what is decoded.
                "include base64_decode($x);",
                "include 'cache/' . md5($x) . '.php';",
            ],
        );
    }

    #[test]
    fn a_file_that_is_no_code() {
        check(
            &[Unusual],
            &[
                "include 'images/a.png';",
                "@include __DIR__ . '/fonts/a.TTF';",
                "include __DIR__ . '/.a';",
                "include '.a.php';",
                "include \"$dir/a.ico\";",
                "include $x . '.gif' . '';",
                "$p = $x . '/a.woff'; include \"$p\";",
            ],
        );
        check(
            &[],
            &[
                "include $x . '.php';",
                "include '../a.php';",
                "include './a.php';",
                "include $x . '/../a.php';",
                "include 'css/a.css';",
                "include 'icons/a.svg';",
                "include 'a.png.php';",
                "include 'images.png/a.php';",
                "include 'a.gif' . $x;",
                "echo 'a.png'; include $x;",
            ],
        );
    }

    #[test]
    fn request_values_that_are_called() {
        check(
            &[Called],
            &[
                "$_GET['a']('x');",
                "$_GET['a']($_POST['b']);",
                "$f = $_REQUEST['a']; $f();",
                "call_user_func($_POST['a'], 1);",
                "array_map($_POST['a'], $x);",
                "($_COOKIE['a'])('x');",
                "$f = '' . $_GET['a'] . $_GET['b']; $f('x');",
                "$f = \"{$_GET['a']}\"; $f('x');",
            ],
        );
        check(
            &[],
            &[
                "$f = $_REQUEST['a']; new $f();",
                "$f = $_REQUEST['a']; $this->$f();",
                "$o->$f($_GET['a']);",
                "$f($_GET['a']);",
                "$h = ['x' => 'f']; $h[$_GET['a']]();",
                "usort($x, 'cmp');",
                "$callbacks[$_GET['a']]($x);",
                // The request completes a name that is given here.
                "call_user_func('A::ajax_' . $_GET['a'] . '_callback');",
                "$f = \"get_{$_GET['a']}\"; $f();",
                "$f = $prefix . $_GET['a']; $f();",
            ],
        );
    }

    #[test]
    fn decoded_data_that_is_executed() {
        check(
            &[Decoded],
            &[
                "eval(base64_decode('ZWNobyAxOw=='));",
                "eval(gzinflate(base64_decode($x)));",
                "eval('?>' . gzuncompress(base64_decode('x')));",
                "$a = 'ZWNobyAxOw=='; $b = base64_decode($a); eval($b);",
                "$a = str_rot13($x); $a = trim($a); assert($a);",
                "$f = create_function('', base64_decode($x));",
                "$f = 'base64_decode'; eval($f($x));",
                "eval(implode('', array_map('base64_decode', $x)));",
                "function d($x) { $y = gzinflate($x); return $y; } eval(d('x'));",
                "eval(D('x')); function d($x) { return base64_decode($x); }",
            ],
        );
        check(&[Request, Decoded], &["eval(base64_decode($_POST['a']));"]);
    }

    #[test]
    fn decoded_data_that_is_not_executed() {
        check(
            &[],
            &[
                // Images, tokens and archives.
                "header('Content-Type: image/png'); echo base64_decode('iVBORw0KGgo=');",
                "file_put_contents('a.png', base64_decode($x));",
                "$img = 'data:image/png;base64,' . base64_encode($x);",
                "$a = json_decode(base64_decode($token), true); echo $a['name'];",
                "$x = gzinflate(substr($data, 10)); return $x;",
                // Template engines and code that writes code.
                "eval('?>' . $this->compile($template));",
                "ob_start(); extract($vars); include $file; return ob_get_clean();",
                "$code = file_get_contents($file); eval('?>' . $code);",
                "eval('class ' . $name . ' extends Base {}');",
                "class T { function render($t) { $c = base64_decode($t); return $this->eval($c); } }",
                "function icon($x) { return base64_decode($x); } echo icon('x');",
                "eval($x); $x = base64_decode('x');",
            ],
        );
    }

    #[test]
    fn remote_content_that_is_executed() {
        check(
            &[Remote],
            &[
                "eval(file_get_contents('http://example.test/a.txt'));",
                "eval('?>' . file_get_contents(\"https://example.test/$x\"));",
                "$u = 'http://example.test/' . $x; $c = file_get_contents($u); eval($c);",
                "$c = curl_exec($h); curl_close($h); eval($c);",
                "$r = wp_remote_get($u); eval(wp_remote_retrieve_body($r));",
            ],
        );
        check(
            &[],
            &[
                "$c = file_get_contents('http://example.test/version'); echo $c;",
                "$c = curl_exec($h); $j = json_decode($c); update($j->version);",
                "eval(file_get_contents('a.php'));",
                "file_put_contents('a.zip', file_get_contents('https://example.test/a.zip'));",
            ],
        );
    }

    #[test]
    fn function_names_that_are_put_together() {
        check(
            &[Built],
            &[
                "$f = 'sys' . 'tem'; $f('date');",
                "$f = 'ba' . 'se' . (60 + 4) . '_decode'; echo $f('eA==');",
                "$a = 'sys'; $b = 'tem'; $f = \"$a${b}\"; $f('date');",
                r#"$f = "\x73ystem"; $f('date');"#,
                r#""\163\171stem"('date');"#,
                "$s = 'abcdefghijklmnopqrstuvwxyz'; $f = $s[4].$s[23].$s[4].$s[2]; $f('date');",
                "$f = chr(115) . chr(0x79) . 'stem'; $f('date');",
                "$f = strrev('metsys'); $f('date');",
                "$f = str_rot13('flfgrz'); $f('date');",
                "$f = base64_decode('c3lzdGVt'); $f('date');",
                "$f = hex2bin('73797374656d'); $f('date');",
                "$f = str_replace('x', '', 'sxyxsxtem'); $f('date');",
                "$f = 'as'; $f .= 'sert'; $f('1');",
                "call_user_func('sys' . 'tem', 'date');",
                "if ($x) { $f = 'sys' . 'tem'; } $f('date');",
                "$f = 'systel' ^ \"\\0\\0\\0\\0\\0\\1\"; $f('date');",
            ],
        );
        check(
            &[],
            &[
                // Names that are put together from parts that are not known, or that run nothing.
                "$f = 'get_' . $type; $f($x);",
                "$f = 'array_' . 'map'; $f($x);",
                "$f = 'plugin_' . 'init'; add_action('init', $f); $f();",
                "$f = 'imagecreatefrom' . strtolower($type); $img = $f($file);",
                "$f = 'system'; echo $f;",
                "$f = 'exec'; $f('date');",
                "echo 'sys' . 'tem';",
                "if (function_exists('gz' . 'inflate')) { echo 1; }",
                "$m = 'ex' . 'ec'; $this->$m('date');",
            ],
        );
    }

    /// Shapes of real code that must be read correctly up to the structure behind them.
    #[test]
    fn the_reader_keeps_its_place() {
        for before in [
            "$a = <<<X\n \"{$b['c']}\" ' /* \nX;",
            "switch ($a) { case 'x': case Y::Z: break; default: f(); }",
            "do { $i++; } while ($i < 3);",
            "for ($i = 0, $j = 1; $i < 3; $i++) f($i);",
            "abstract class A extends B implements C { const X = 'a' . 'b'; private ?int $x = null; abstract function f(?A $a, B|C &...$b): ?static; }",
            "#[A(1, 'b')] final class D { public function __construct(private readonly int $x = 0,) {} }",
            "enum S: string { case A = 'a'; public static function f(): self { return self::A; } }",
            "$x = match(true) { $a > 1, $b => 'c', default => throw new E('x') };",
            "$x = new class($a) extends B { public $y = [1]; function f() { return new static; } };",
            "$x = static fn(int $a): int => $a <=> 1;",
            "[$a, [, $b]] = $c; list('x' => $a) = $c; $a[] = 1; $a['b']['c'] .= 'd'; $a->b->c = 1; A::$b = 2;",
            "try { f(); } catch (A | B $e) { } finally { }",
            "use A\\{B, C as D}; use function A\\f; namespace X { const Y = 1; }",
            "if ($a): ?> html ' \" <?php elseif ($b): f(); else: g(); endif;",
            "$f = function &(array $a = ['x' => 1]) use (&$b): array { return $a; };",
            "echo \"${a} {$b->c()} \\{$d} $e[0] $f->g \\\"\"; $x = $a ? $b : ($c ?: $d);",
            "$x = (int) $a ** -2 % 3 . 'x' . 1.5e3 . .5; $y = $a and $b or die('x'); goto end; end:",
            "$x = &$y; $x = @$y['a']{'b'}; declare(strict_types=1);",
            "a: if ($a) { if ($b) c(); else if ($d) e(); else { f(); } } while (true) break;",
            "f(...); $x = f(name: 1, other: $b); $x = new (A::class)(1); $x = $a?->b?->c(1)['d'];",
        ] {
            for code in [format!("{before} eval($_POST['a']);"), format!("function q() {{ {before} }} eval($_POST['a']);")] {
                assert_eq!(structures(&code), [Request], "{code}");
            }
            assert_eq!(structures(before), [], "{before}");
        }
    }

    #[test]
    fn only_the_agreed_structures_are_suspicious() {
        let strong: Vec<_> = STRUCTURES.iter().filter(|(s, ..)| s.level() == Level::Suspicious).map(|(_, name, _)| *name).collect();
        assert_eq!(
            strong,
            [
                "request_data_reaches_execution",
                "decoded_data_reaches_execution",
                "remote_content_reaches_execution",
                "zip_content_reaches_execution",
                "encoded_path_reaches_include"
            ]
        );
        let of = |code: &str| examine(code.as_bytes(), &|| None).suspicions().len();
        assert_eq!(of("<?php eval($_POST['a']);"), 1);
        assert_eq!(of("<?php include $_GET['a']; $_GET['f'](1); $f = 'sys' . 'tem'; $f('date');"), 0);
        assert_eq!(of("<?php require 'phar://a.phar/a.php'; include 'images/a.png';"), 0);
    }

    #[test]
    fn many_weak_findings_never_hide_a_strong_one() {
        let weak = "include $_GET['a'];\n".repeat(LIMITS.per_file + 5);
        let f = facts(format!("<?php\n{weak}eval($_POST['a']);\n").as_bytes());
        assert_eq!((f.observations.len(), f.more), (LIMITS.per_file, 6));
        let last = f.observations.last().unwrap();
        assert_eq!((last.structure, last.line), (Request, LIMITS.per_file as u64 + 7));
        // Strong ones are kept in the order of the file.
        let f = facts(format!("<?php\n{}{weak}", "eval($_POST['a']);\n".repeat(LIMITS.per_file + 1)).as_bytes());
        assert!(f.observations.iter().all(|o| o.structure == Request) && f.observations.len() == LIMITS.per_file);
    }

    #[test]
    fn a_stored_result_comes_back_as_it_was_and_only_for_this_version() {
        for code in ["", "text", "<?php echo 1;", "<?php eval($_POST['a']); include $_GET['b'];", "Use <?php echo 1; That's"] {
            let php = examine(code.as_bytes(), &|| None);
            let text = serde_json::to_string(&php.stored().unwrap()).unwrap();
            let mut stored: Stored = serde_json::from_str(&text).unwrap();
            assert_eq!(stored.restore(), Some(php), "{code}");
            stored.version += 1;
            assert_eq!(stored.restore(), None, "{code}");
        }
        assert_eq!(Php::NotExamined.stored(), None);
    }

    #[test]
    fn lines_and_sources_are_named() {
        let f = facts(b"\n<p>\n<?php\n$a = $_POST['a'];\n\n$b = \"\n\";\nsystem($a . $b); system($a);\neval($_GET['x']);");
        let v: Vec<_> = f.observations.iter().map(|o| (o.line, o.source_line, o.structure)).collect();
        assert_eq!(v, [(8, Some(4), Request), (9, Some(9), Request)]);
        assert!(f.observations.iter().all(|o| !o.reason.is_empty()));
    }

    #[test]
    fn content_without_php_code_is_not_analysed() {
        for body in [&b""[..], b"eval($_POST['a']);", b"<?xml version='1.0'?>", b"\x89PNG\r\n\x1a\n\0\0\0\0\0\0\0\0<?= eval($_POST['a']);"]
        {
            assert_eq!(examine(body, &|| None), Php::NoCode, "{}", String::from_utf8_lossy(body));
        }
        let image = [&b"\x89PNG\r\n\x1a\n\0\0\0\0\0\0\0\0"[..], b"<?php eval($_POST['a']);"].concat();
        assert_eq!(facts(&image).observations.len(), 1, "the long tag counts anywhere");
    }

    #[test]
    fn every_limit_is_said_and_keeps_what_was_found() {
        let first = "<?php eval($_POST['a']);\n";
        let limited = |rest: &str| {
            let f = facts(format!("{first}{rest}").as_bytes());
            assert_eq!(f.observations.first().map(|o| o.structure), Some(Request));
            f.limit
        };
        assert_eq!(limited("$x = 'open"), Some(Limit::Unterminated));
        assert_eq!(limited("/* open"), Some(Limit::Unterminated));
        for deep in
            ["(", "[", "f(", "-(", "function(){", "class A{function f(){", "new class{", "if(1)", "{", "$a=", "$a?", "include ", "fn()=>"]
        {
            assert_eq!(limited(&deep.repeat(20_000)), Some(Limit::Nesting), "{deep}");
        }
        assert_eq!(limited(&"1;".repeat(LIMITS.tokens / 2)), Some(Limit::Tokens));
        assert_eq!(limited(&(0..5000).map(|i| format!("$a{i}='x';")).collect::<String>()), Some(Limit::Names));
        assert_eq!(limited(&(0..65).map(|i| format!("function f{i}(){{return gzinflate(1);}}")).collect::<String>()), Some(Limit::Names));
        assert_eq!(limited("strrev(strrev(strrev(strrev('a'))));"), Some(Limit::Strings));
        assert_eq!(limited(&"$a='';$a.=$b='x'.'y';".repeat(10)), None);
        let join = format!("$a='{}';{}", "a".repeat(200), "$a.'b';".repeat(50_000));
        assert_eq!(limited(&join), Some(Limit::Strings));
        assert_eq!(limited(&" ".repeat(LIMITS.input)), Some(Limit::Input));
        for limit in [Limit::Stopped, Limit::Time] {
            match examine(format!("{first}{}", " ".repeat(200_000)).as_bytes(), &|| Some(limit)) {
                Php::Found(f) => assert_eq!(f.limit, Some(limit)),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Long content of every kind is read within the work limit, which is linear in its length.
    #[test]
    fn hostile_content_needs_bounded_work() {
        for unit in [
            "\"",
            "'",
            "`",
            "\"{$a[",
            "$a[",
            "<<<A\n",
            "<<<",
            "/*",
            "//",
            "#",
            "#[",
            "$",
            "$$",
            "\\",
            "\0",
            "\u{ff}",
            "}",
            ")",
            "]",
            "?>",
            "<?php ",
            "?><?php ",
            "=",
            "?",
            ":",
            "->",
            "::",
            ".",
            "'a'.",
            "!",
            "~",
            "&",
            "@",
            "(int)",
            "( ",
            "$a.=$a;",
            "$a=\"$a$a\";",
            "function ",
            "function f(",
            "class ",
            "use(",
            "foreach(",
            "foreach($_GET as ",
            "match(",
            "a\\",
            "0",
            "0.",
            "}{",
            "$_FILES[",
            "\"$_FILES[$_FILES[\";",
            "else ",
            "new ",
            "return ",
            ",",
            "=>",
            ";",
        ] {
            let body = format!("<?php {}", unit.repeat(200_000 / unit.len()));
            let f = facts(body.as_bytes());
            assert_ne!(f.limit, Some(Limit::Work), "{unit}");
            assert!(f.observations.len() <= LIMITS.per_file);
        }
    }

    /// Any bytes: no panic, the same answer twice, lines within the file.
    #[test]
    fn arbitrary_content_is_handled() {
        const PARTS: &[&str] = &[
            "<?php ",
            "?>",
            "$a",
            "$_POST",
            "['a']",
            "[0]",
            "eval",
            "(",
            ")",
            "{",
            "}",
            "[",
            "]",
            "'",
            "\"",
            "`",
            "\\",
            ".",
            "=",
            ".=",
            ";",
            ",",
            "->",
            "::",
            "base64_decode",
            "'YQ=='",
            "\"\\x61$a\"",
            "<<<A\n",
            "\nA",
            "/*",
            "*/",
            "//",
            "\n",
            "function ",
            "f",
            "fn",
            "=>",
            "class ",
            "if",
            "else ",
            "foreach",
            " as ",
            "?",
            ":",
            "??",
            "new ",
            "use ",
            "match",
            "include ",
            "call_user_func",
            "chr",
            "115",
            "-",
            "^",
            "~",
            "!",
            "(int)",
            "$",
            "\0",
            "\u{e9}",
            "#[",
            "return ",
        ];
        let mut x = 1u32;
        for _ in 0..30_000 {
            let mut body = String::from("<?php ");
            for _ in 0..24 {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                body.push_str(PARTS[(x >> 16) as usize % PARTS.len()]);
            }
            let f = facts(body.as_bytes());
            assert_eq!(f, facts(body.as_bytes()));
            let lines = body.lines().count() as u64 + 1;
            assert!(f.observations.iter().all(|o| (1..=lines).contains(&o.line)), "{body}");
            assert_ne!(f.limit, Some(Limit::Work), "{body}");
        }
    }

    #[test]
    fn many_structures_in_a_file_are_counted_not_listed() {
        let f = facts(format!("<?php {}", "eval($_GET[1]);\n".repeat(50)).as_bytes());
        assert_eq!((f.observations.len(), f.more, f.limit), (LIMITS.per_file, 34, None));
    }

    fn file(path: &str, body: &[u8]) -> FileResult {
        let mut f = FileResult::new(path.into(), false, 1, Disposition::Scanned, vec![], vec![], false, 0);
        (f.path_bytes, f.php) = (path.as_bytes().to_vec(), examine(body, &|| None));
        f
    }

    #[test]
    fn the_report_counts_everything_it_leaves_out() {
        let finding = Finding {
            engine: Engine::Hash,
            rule_id: "r".into(),
            rule_name: "r".into(),
            source: "s".into(),
            provider: "p".into(),
            author: None,
            rule_metadata: Default::default(),
            content_view: None,
            class: Default::default(),
        };
        let mut detected = FileResult::new("/a".into(), false, 1, Disposition::Scanned, vec![], vec![finding], false, 0);
        detected.php = examine(b"<?php eval($_GET[1]); include $_GET[2]; '", &|| None);
        let mut cached = file("/b", b"");
        cached.cache = CacheUse::Hit;
        let error = FileResult::new("/c".into(), false, 1, Disposition::Error, vec![Reason::PermissionDenied], vec![], true, 0);
        let skipped = FileResult::new("/d".into(), false, 1, Disposition::Skipped, vec![Reason::Symlink], vec![], false, 0);
        let mut v = vec![detected, cached, error, skipped, file("/e", b"text"), file("/f", b"<?php echo 1;")];
        let r = report(&v, Numbers::default(), false);
        assert_eq!((r.files_analysed, r.files_without_php, r.files_incomplete, r.files_observed), (2, 2, 1, 1));
        assert_eq!((r.files_with_suspicious, r.files_with_informational), (1, 1), "one file can have both");
        assert_eq!((r.files_reused_from_cache, r.files_not_fully_read, r.complete), (1, 1, false));
        assert_eq!((r.incomplete_by_limit["unterminated"], r.counts["request_data_reaches_execution"]), (1, 1));
        assert_eq!((r.files[0].detected, r.files[0].incomplete, r.files[0].observations.len()), (true, true, 2));
        assert_eq!((r.incomplete_files.len(), r.incomplete_files[0].limit), (1, Limit::Unterminated));
        v = (0..1100).map(|i| file(&format!("/{i:04}"), b"<?php eval($_GET[1]); '")).collect();
        let r = report(&v, Numbers::default(), false);
        assert_eq!((r.files.len(), r.files_omitted, r.files_observed), (1000, 100, 1100));
        assert_eq!((r.incomplete_files.len(), r.incomplete_files_omitted), (100, 1000));
        assert!(
            report(&[], Numbers::default(), false).complete && !report(&[], Numbers::default(), true).complete,
            "an interrupted scan is never complete"
        );
    }

    #[test]
    fn a_document_that_quotes_php_does_not_make_the_analysis_incomplete() {
        let quotes: &[u8] = b"# Manual\n<?php eval($_GET[1]);\nThat's all";
        let one = |path: &str, body: &[u8]| {
            let mut f = FileResult::new(path.into(), false, 1, Disposition::Scanned, vec![], vec![], false, 1);
            (f.path_bytes, f.php) = (path.as_bytes().to_vec(), examine(body, &|| None));
            let r = report(&[f], Numbers::default(), false);
            assert_eq!((r.files_analysed, r.files_incomplete + r.documents_unterminated, r.files_observed), (1, 1, 1), "{path}");
            assert_eq!((r.complete, r.incomplete_files.len() as u64), (r.files_incomplete == 0, r.files_incomplete), "{path}");
            assert!(r.files[0].incomplete, "{path}");
            r.complete
        };
        for path in ["/README.md", "/a.php/README", "/a.txt", "/php", "/a.php.html"] {
            assert!(one(path, quotes), "{path}");
        }
        for path in ["/a.php", "/a.PHTML", "/a.inc", "/.php"] {
            assert!(!one(path, quotes), "{path}");
        }
        for start in ["", " \n", "\u{feff}", "#!/usr/bin/php\n", "\u{feff}#!/usr/bin/php\n\n"] {
            assert!(!one("/a.txt", format!("{start}<?php eval($_GET[1]); '").as_bytes()), "{start:?}");
        }
        let deep = format!("text <?php eval($_GET[1]); {}", "[".repeat(1000));
        assert!(!one("/README.md", deep.as_bytes()), "every other limit counts for every file");
    }

    #[test]
    fn a_record_stays_small() {
        assert!(size_of::<Php>() <= 16 && size_of::<Facts>() <= 40 && size_of::<Observation>() <= 56);
    }
}
