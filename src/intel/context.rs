// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Observations about the place and name of files and the same content in several sites, from the bytes of the scan
// Implements: ADR-014, SEC-001, SEC-013
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — observation rules, PHP placeholder recognition, correlation and unit tests
// =============================================================================
//! File context: what the place and the name of a file say about its content, and where else in the
//! scan the same content was found (`scan --observations`).
//!
//! Information only. An observation is never a finding: it changes no verdict, no coverage, no
//! result and no exit code.
//!
//! [`examine`] runs in the scan worker on the bytes the scan has already read, so nothing is read twice.
//! It keeps at most one small record per observed file. [`report`] runs once at the end, over the
//! results in path order: its output does not depend on the number of workers. All it keeps on
//! top of the results is bounded by [`Limits`], and what is over a limit is counted.
//!
//! Applications put harmless PHP files where no code belongs: empty index files, cache entries that
//! begin with an exit statement, arrays of values. [`runs_code`] recognises them by what they can do,
//! never by their name: only a file whose every token is known to be harmless is left out.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::filesystem::reader::sha256;
use crate::intel::duplicates::PathName;
use crate::model::{CacheUse, Disposition, FileResult};
use crate::reporting::operator::site_of;

/// The explanation at the top of the block.
pub const NOTE: &str = "An observation is not a detection. It names something unusual about the place or the name of a file, \
     and it does not change the result or the exit code";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    CodeWithImageExtension,
    PhpTagInImageFile,
    PhpInUploadDirectory,
    PhpInImageDirectory,
    PhpInCacheDirectory,
}

/// Every code with its stable name.
pub const CODES: &[(Code, &str)] = &[
    (Code::CodeWithImageExtension, "code_with_image_extension"),
    (Code::PhpTagInImageFile, "php_tag_in_image_file"),
    (Code::PhpInUploadDirectory, "php_in_upload_directory"),
    (Code::PhpInImageDirectory, "php_in_image_directory"),
    (Code::PhpInCacheDirectory, "php_in_cache_directory"),
];

/// One observation: the stable code and the same in plain words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Observation {
    pub code: Code,
    pub reason: &'static str,
}

/// What a file is by its first bytes, as far as it matters here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    Php,
    Script,
    Program,
}

/// What the scan worker found out about one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Context {
    /// Not looked at: observations are off, the content was not read completely, or the file
    /// changed meanwhile.
    #[default]
    NotExamined,
    Nothing,
    /// PHP code in the directory where Drupal keeps its compiled templates: counted, not listed.
    CompiledTemplate,
    Observed(Box<Facts>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub observations: Vec<Observation>,
    sha256: [u8; 32],
}

const IMAGE_EXTENSIONS: &[&str] = &["avif", "bmp", "gif", "ico", "jpeg", "jpg", "png", "svg", "tif", "tiff", "webp"];
/// File names that web servers are commonly set up to run as PHP.
pub(super) const PHP_EXTENSIONS: &[&str] = &["phar", "php", "php3", "php4", "php5", "php7", "php8", "pht", "phtml"];

/// Whether web servers commonly run a file with this name as PHP.
pub(super) fn php_name(path: &[u8]) -> bool {
    let name = path.rsplit(|c| *c == b'/').next().unwrap_or_default();
    let Some(at) = name.iter().rposition(|c| *c == b'.') else { return false };
    let extension = name.get(at + 1..).unwrap_or_default();
    PHP_EXTENSIONS.iter().any(|e| extension.eq_ignore_ascii_case(e.as_bytes()))
}

/// Whether [`examine`] names PHP code with this path as an observation, because of its place.
pub(super) fn observed_place(path: &str) -> bool {
    place_of(path).is_some_and(|p| p != Place::Template)
}

/// Examine a file from its path and its complete content. `digest`: its SHA-256, if already known.
pub fn examine(path: &str, body: &[u8], digest: Option<[u8; 32]>) -> Context {
    let name = path.rsplit_once('/').map_or(path, |(_, n)| n);
    let extension = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let content = content_of(body);
    let mut observations = Vec::new();
    let mut add = |code, reason| observations.push(Observation { code, reason });
    if IMAGE_EXTENSIONS.contains(&extension.as_str()) {
        let code = Code::CodeWithImageExtension;
        match content {
            Some(Content::Php) => add(code, "The file is named like an image, but its content starts as PHP code"),
            Some(Content::Script) => add(code, "The file is named like an image, but its content starts as a script"),
            Some(Content::Program) => add(code, "The file is named like an image, but its content is a Linux program (ELF)"),
            None if (0..body.len()).any(|i| body[i] == b'<' && php_tag(body.split_at(i).1)) => {
                add(Code::PhpTagInImageFile, "The file is named like an image, and there is a PHP opening tag inside it");
            }
            None => {}
        }
    }
    let mut template = false;
    if (content == Some(Content::Php) || PHP_EXTENSIONS.contains(&extension.as_str()))
        && let Some(place) = place_of(path)
        && runs_code(body)
    {
        match place {
            Place::Upload => add(Code::PhpInUploadDirectory, "PHP code in a directory for uploaded files"),
            Place::Image => add(Code::PhpInImageDirectory, "PHP code in a directory for images"),
            Place::Cache => add(Code::PhpInCacheDirectory, "PHP code in a cache directory; some applications write such files themselves"),
            Place::Template => template = true,
        }
    }
    match (observations.is_empty(), template) {
        (true, false) => Context::Nothing,
        (true, true) => Context::CompiledTemplate,
        _ => Context::Observed(Box::new(Facts { observations, sha256: digest.unwrap_or_else(|| sha256(body)) })),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Upload,
    Image,
    Cache,
    Template,
}

/// The kind of directory `path` lies in, by the outermost directory name that says so. If the path
/// shows a document root, only the directories below it count. Names are compared exactly: source
/// trees use capitalised names (`src/Images`) for code.
fn place_of(path: &str) -> Option<Place> {
    let (dir, _) = path.rsplit_once('/')?;
    let below = site_of(path).and_then(|s| dir.strip_prefix(s)).unwrap_or(dir);
    let parts: Vec<&str> = below.split('/').filter(|p| !p.is_empty()).collect();
    let mut package = false;
    for (i, part) in parts.iter().enumerate() {
        let before = |n: usize| i.checked_sub(n).and_then(|k| parts.get(k)).copied();
        match *part {
            "uploads" => return Some(Place::Upload),
            "files" if before(2) == Some("sites") => {
                return Some(if parts.get(i + 1) == Some(&"php") { Place::Template } else { Place::Upload });
            }
            // Below these names "images" is a part of a program: code about images, or templates that produce them.
            "vendor" | "node_modules" | "src" => package = true,
            "images" | "img" if !package => return Some(Place::Image),
            "cache" if matches!(before(1), Some("wp-content" | "administrator")) => return Some(Place::Cache),
            _ => {}
        }
    }
    None
}

fn content_of(body: &[u8]) -> Option<Content> {
    if body.starts_with(b"\x7fELF") {
        return Some(Content::Program);
    }
    let text = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let php = |b: &[u8]| {
        let b = b.trim_ascii_start();
        php_tag(b) || b.starts_with(b"<?=")
    };
    if php(text) {
        return Some(Content::Php);
    }
    let rest = text.strip_prefix(b"#!")?;
    let line = rest.split(|c| *c == b'\n').next().unwrap_or_default();
    if php(rest.split_at(line.len()).1) {
        return Some(Content::Php);
    }
    line.trim_ascii_start().starts_with(b"/").then_some(Content::Script)
}

/// `b` begins with `<?php`, in any case, and what PHP requires after it.
fn php_tag(b: &[u8]) -> bool {
    b.get(..5).is_some_and(|t| t.eq_ignore_ascii_case(b"<?php")) && b.get(5).is_none_or(u8::is_ascii_whitespace)
}

/// Whether the PHP file can do more than nothing. `false` only if every token up to the end, or up
/// to an exit statement that always runs, is known to be harmless: comments, literals, `defined`
/// checks, exit, a header or status with literal values, returned literals. Everything else counts
/// as code, also what is not understood. One pass over the content.
pub(super) fn runs_code(mut b: &[u8]) -> bool {
    let tag = |b: &[u8]| b.starts_with(b"<?") || script_tag(b);
    while let Some(at) = (0..b.len()).find(|i| tag(b.split_at(*i).1)) {
        b = b.split_at(at).1;
        if script_tag(b) {
            return true;
        }
        if b.get(..5).is_some_and(|t| t.eq_ignore_ascii_case(b"<?xml")) {
            b = b.split_at(5).1;
        } else if !php_tag(b) {
            return true;
        } else {
            match block(b.split_at(5).1) {
                Block::Code => return true,
                Block::Exit => return false,
                Block::End(rest) => b = rest,
            }
        }
    }
    false
}

/// `b` begins with `<script language="php">`, which PHP 5 accepts as an opening tag.
fn script_tag(b: &[u8]) -> bool {
    let after = |b: &[u8], word: &[u8]| b.get(..word.len()).is_some_and(|w| w.eq_ignore_ascii_case(word)).then_some(word.len());
    let Some(n) = after(b, b"<script") else { return false };
    let rest = b.split_at(n).1;
    let blank = rest.trim_ascii_start();
    let Some(n) = after(blank, b"language").filter(|_| blank.len() < rest.len()) else { return false };
    let Some(value) = blank.split_at(n).1.trim_ascii_start().strip_prefix(b"=") else { return false };
    let value = value.trim_ascii_start();
    [&b"php"[..], b"\"php\"", b"'php'"]
        .iter()
        .any(|v| after(value, v).is_some_and(|n| value.split_at(n).1.trim_ascii_start().starts_with(b">")))
}

/// How a PHP block ends.
enum Block<'a> {
    /// With something that is, or may be, code.
    Code,
    /// With an exit that always runs: PHP executes nothing after it.
    Exit,
    /// With its closing tag or the end of the file; the rest follows.
    End(&'a [u8]),
}

/// The token before the current one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Prev {
    /// A statement begins here.
    Start,
    /// A name that may be followed by an argument list.
    Word,
    Operator,
    /// A value. An argument list after it would call it.
    Value,
}

fn block(mut b: &[u8]) -> Block<'_> {
    let (mut prev, mut depth) = (Prev::Start, 0usize);
    loop {
        b = skip_blank(b);
        if let Some(rest) = b.strip_prefix(b"?>") {
            return Block::End(rest);
        }
        let Some((c, rest)) = b.split_first() else { return Block::End(b) };
        (b, prev) = match c {
            b'\'' | b'"' => match skip_string(b) {
                Some(rest) => (rest, Prev::Value),
                None => return Block::Code,
            },
            b'0'..=b'9' => (skip_name(b), Prev::Value),
            b'(' if prev != Prev::Value => {
                depth += 1;
                (rest, Prev::Operator)
            }
            b'[' => {
                depth += 1;
                (rest, Prev::Operator)
            }
            b'{' => {
                depth += 1;
                (rest, Prev::Start)
            }
            b')' | b']' => {
                depth = depth.saturating_sub(1);
                (rest, Prev::Value)
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                (rest, Prev::Start)
            }
            b';' => (rest, Prev::Start),
            // A single | could be the start of |>, which calls what follows it.
            b'|' | b'&' => match rest.split_first() {
                Some((d, rest)) if d == c => (rest, Prev::Operator),
                _ => return Block::Code,
            },
            b'!' | b',' | b'.' | b'=' | b'>' | b'-' | b'+' | b'?' | b':' | b'@' | b'\\' => (rest, Prev::Operator),
            c if c.is_ascii_alphabetic() || *c == b'_' => {
                let rest = skip_name(b);
                let word = b.split_at(b.len() - rest.len()).0.to_ascii_lowercase();
                let kind = match word.as_slice() {
                    b"exit" | b"die" if prev == Prev::Start && depth == 0 && ends_statement(rest) => return Block::Exit,
                    b"exit" | b"die" | b"array" | b"defined" | b"if" | b"header" | b"http_response_code" => Prev::Word,
                    b"or" | b"and" | b"return" => Prev::Operator,
                    b"true" | b"false" | b"null" => Prev::Value,
                    _ => return Block::Code,
                };
                (rest, kind)
            }
            _ => return Block::Code,
        };
    }
}

/// After `exit`: nothing, `()` or one literal in brackets, then the end of the statement.
fn ends_statement(b: &[u8]) -> bool {
    let mut b = skip_blank(b);
    if let Some(rest) = b.strip_prefix(b"(") {
        b = skip_blank(rest);
        if b.starts_with(b"'") || b.starts_with(b"\"") {
            let Some(rest) = skip_string(b) else { return false };
            b = rest;
        } else if b.first().is_some_and(u8::is_ascii_digit) {
            b = skip_name(b);
        }
        let Some(rest) = skip_blank(b).strip_prefix(b")") else { return false };
        b = skip_blank(rest);
    }
    b.is_empty() || b.starts_with(b";") || b.starts_with(b"?>")
}

/// Behind white space and comments. A line comment also ends at a closing tag.
fn skip_blank(mut b: &[u8]) -> &[u8] {
    loop {
        b = b.trim_ascii_start();
        if b.starts_with(b"//") || (b.starts_with(b"#") && !b.starts_with(b"#[")) {
            let end = (0..b.len()).find(|i| matches!(b[*i], b'\n' | b'\r') || b.split_at(*i).1.starts_with(b"?>"));
            b = b.split_at(end.unwrap_or(b.len())).1;
        } else if let Some(rest) = b.strip_prefix(b"/*") {
            let end = rest.windows(2).position(|w| w == b"*/");
            b = end.map_or(&[][..], |i| rest.split_at(i).1.split_at(2).1);
        } else {
            return b;
        }
    }
}

/// Behind a name or number.
fn skip_name(b: &[u8]) -> &[u8] {
    let end = b.iter().position(|c| !(c.is_ascii_alphanumeric() || *c == b'_' || *c >= 0x80));
    b.split_at(end.unwrap_or(b.len())).1
}

/// Behind the string that starts here; `None` if it does not end or has a variable in it.
fn skip_string(b: &[u8]) -> Option<&[u8]> {
    let (quote, mut b) = b.split_first()?;
    loop {
        let (c, rest) = b.split_first()?;
        b = match c {
            b'\\' => rest.split_first()?.1,
            b'$' if *quote == b'"' => return None,
            c if c == quote => return Some(rest),
            _ => rest,
        };
    }
}

/// Bounds of the report and of what the correlation keeps.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Observed files listed.
    pub files: usize,
    /// Pairs of a content and a site that are compared.
    pub places: usize,
    /// Directories with detected files that are remembered.
    pub directories: usize,
    /// Contents listed as found in several sites.
    pub contents: usize,
    /// Sites listed per content.
    pub sites: usize,
}

pub const LIMITS: Limits = Limits { files: 1000, places: 100_000, directories: 10_000, contents: 100, sites: 20 };

/// The `observations` block of the scan report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub note: &'static str,
    /// Every file of the scan was examined and compared. Says nothing about the malware scan,
    /// which has its own coverage.
    pub complete: bool,
    pub files_examined: u64,
    /// Not examined: the incremental cache answered for them, so their content was not read.
    pub files_reused_from_cache: u64,
    /// Not examined: not readable, too large, changed or stopped.
    pub files_not_fully_read: u64,
    /// Compiled templates in the directory where Drupal writes them (not listed).
    pub compiled_templates: u64,
    pub files_observed: u64,
    /// Observed files per code, zeros included.
    pub counts: BTreeMap<&'static str, u64>,
    /// In path order.
    pub files: Vec<ObservedFile>,
    pub files_omitted: u64,
    /// Observed files whose exact content is in two or more sites.
    pub same_content: Vec<SameContent>,
    pub same_content_omitted: u64,
    /// Observed files left out of the comparison between sites (limit reached).
    pub files_not_compared: u64,
    /// Detected files whose directory was not remembered (limit reached).
    pub detections_not_compared: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObservedFile {
    #[serde(flatten)]
    pub path: PathName,
    pub observations: Vec<Observation>,
    /// A rule matched this file too.
    pub detected: bool,
    /// A rule matched another file in the same directory.
    pub detected_in_same_directory: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SameContent {
    pub reason: &'static str,
    pub files: u64,
    pub sites: u64,
    pub examples: Vec<SiteFile>,
    pub sites_omitted: u64,
}

/// One site with the content and the first file there.
#[derive(Debug, Clone, Serialize)]
pub struct SiteFile {
    pub site: String,
    pub files: u64,
    #[serde(flatten)]
    pub path: PathName,
}

fn directory(f: &FileResult) -> &str {
    f.path.rsplit_once('/').map_or("", |(d, _)| d)
}

/// Files by what was found out about them. A result that adds nothing else to the report need not stay in
/// memory for it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Numbers {
    examined: u64,
    reused_from_cache: u64,
    not_fully_read: u64,
    compiled_templates: u64,
}

impl Numbers {
    /// Count `f`; what was observed about it, if anything.
    pub fn count<'f>(&mut self, f: &'f FileResult) -> Option<&'f Facts> {
        if f.disposition == Disposition::Skipped {
            return None;
        }
        let facts = match &f.context {
            Context::NotExamined if f.cache != CacheUse::None => {
                self.reused_from_cache += 1;
                return None;
            }
            Context::NotExamined => {
                self.not_fully_read += 1;
                return None;
            }
            Context::Nothing => None,
            Context::CompiledTemplate => {
                self.compiled_templates += 1;
                None
            }
            Context::Observed(facts) => Some(&**facts),
        };
        self.examined += 1;
        facts
    }
}

/// The report over the results of a scan, which must be in path order. `others`: the results that are
/// not in `files`; nothing was observed about them and no rule matched.
pub fn report(files: &[FileResult], others: Numbers, interrupted: bool) -> Report {
    report_within(files, others, interrupted, LIMITS)
}

fn report_within(files: &[FileResult], others: Numbers, interrupted: bool, limits: Limits) -> Report {
    let mut r = Report {
        note: NOTE,
        complete: false,
        files_examined: 0,
        files_reused_from_cache: 0,
        files_not_fully_read: 0,
        compiled_templates: 0,
        files_observed: 0,
        counts: CODES.iter().map(|(_, name)| (*name, 0)).collect(),
        files: Vec::new(),
        files_omitted: 0,
        same_content: Vec::new(),
        same_content_omitted: 0,
        files_not_compared: 0,
        detections_not_compared: 0,
    };
    let mut detections: HashMap<&str, u64> = HashMap::new();
    for f in files.iter().filter(|f| !f.findings.is_empty()) {
        if detections.len() < limits.directories || detections.contains_key(directory(f)) {
            *detections.entry(directory(f)).or_default() += 1;
        } else {
            r.detections_not_compared += 1;
        }
    }
    // Content → site → number of files and the first of them.
    let mut contents: HashMap<[u8; 32], BTreeMap<&str, (u64, &FileResult)>> = HashMap::new();
    let mut places = 0;
    let mut numbers = others;
    for f in files {
        let Some(facts) = numbers.count(f) else { continue };
        r.files_observed += 1;
        for (_, name) in CODES.iter().filter(|(c, _)| facts.observations.iter().any(|o| o.code == *c)) {
            *r.counts.entry(name).or_default() += 1;
        }
        if r.files.len() < limits.files {
            let detected = !f.findings.is_empty();
            let nearby = detections.get(directory(f)).copied().unwrap_or(0);
            r.files.push(ObservedFile {
                path: PathName::new(&f.path_bytes),
                observations: facts.observations.clone(),
                detected,
                detected_in_same_directory: nearby > u64::from(detected),
            });
        } else {
            r.files_omitted += 1;
        }
        let Some(site) = site_of(&f.path) else { continue };
        if let Some(seen) = contents.get_mut(&facts.sha256).and_then(|s| s.get_mut(site)) {
            seen.0 += 1;
        } else if places < limits.places {
            places += 1;
            contents.entry(facts.sha256).or_default().insert(site, (1, f));
        } else {
            r.files_not_compared += 1;
        }
    }
    let mut same: Vec<_> = contents.into_values().filter(|sites| sites.len() >= 2).collect();
    let first = |s: &BTreeMap<&str, (u64, &FileResult)>| s.values().next().map(|(_, f)| f.path_bytes.clone());
    same.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| first(a).cmp(&first(b))));
    r.same_content_omitted = same.len().saturating_sub(limits.contents) as u64;
    r.same_content = same
        .iter()
        .take(limits.contents)
        .map(|sites| SameContent {
            reason: "The same content is in several sites",
            files: sites.values().map(|(n, _)| n).sum(),
            sites: sites.len() as u64,
            examples: sites
                .iter()
                .take(limits.sites)
                .map(|(site, (n, f))| SiteFile { site: site.to_string(), files: *n, path: PathName::new(&f.path_bytes) })
                .collect(),
            sites_omitted: sites.len().saturating_sub(limits.sites) as u64,
        })
        .collect();
    r.files_examined = numbers.examined;
    r.files_reused_from_cache = numbers.reused_from_cache;
    r.files_not_fully_read = numbers.not_fully_read;
    r.compiled_templates = numbers.compiled_templates;
    let left_out = r.files_reused_from_cache + r.files_not_fully_read + r.files_not_compared + r.detections_not_compared;
    r.complete = left_out == 0 && !interrupted;
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Engine, Finding, Reason};

    const CODE: &[u8] = b"<?php echo date('Y');";

    fn codes(path: &str, body: &[u8]) -> Vec<Code> {
        match examine(path, body, None) {
            Context::Observed(f) => f.observations.iter().map(|o| o.code).collect(),
            Context::Nothing => Vec::new(),
            other => panic!("{path}: {other:?}"),
        }
    }

    #[test]
    fn code_names_are_the_serialized_names() {
        for (code, name) in CODES {
            assert_eq!(serde_json::to_value(code).unwrap(), *name);
        }
    }

    #[test]
    fn an_image_name_with_other_content_is_observed() {
        use Code::{CodeWithImageExtension as Start, PhpTagInImageFile as Inside};
        for (path, body, want) in [
            ("/s/a.jpg", CODE, vec![Start]),
            ("/s/a.JPG", b"\xef\xbb\xbf\r\n<?PHP\necho 1;", vec![Start]),
            ("/s/a.php.gif", b"<?= 1 ?>", vec![Start]),
            ("/s/a.svg", b"#!/usr/bin/php\n<?php echo 1;", vec![Start]),
            ("/s/a.png", b"#!/bin/sh\necho", vec![Start]),
            ("/s/a.ico", b"\x7fELF\x02\x01", vec![Start]),
            ("/s/a.gif", b"GIF89a....<?php echo 1;", vec![Inside]),
            ("/s/a.webp", b"RIFF<?php", vec![Inside]),
            // Images, and content that only resembles PHP.
            ("/s/a.jpg", b"\xff\xd8\xff\xe0 <?xpacket begin='' ?> <? <?= <?phpx <?ph", vec![]),
            ("/s/a.svg", b"<?xml version=\"1.0\"?><svg/>", vec![]),
            ("/s/a.png", b"#! not a path", vec![]),
            ("/s/a.jpg", b"", vec![]),
            // Not an image name.
            ("/s/readme.txt", b"use <?php echo 1; ?>", vec![]),
            ("/s/jpg", CODE, vec![]),
            ("/s.jpg/a", CODE, vec![]),
        ] {
            assert_eq!(codes(path, body), want, "{path} {:?}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn php_code_is_observed_by_its_place_below_the_document_root() {
        use Code::{PhpInCacheDirectory as Cache, PhpInImageDirectory as Image, PhpInUploadDirectory as Upload};
        for (path, want) in [
            ("/home/u/public_html/wp-content/uploads/2026/a.php", Some(Upload)),
            ("/data/x/uploads/a.phtml", Some(Upload)),
            ("/srv/www/s/sites/example.test/files/a.php", Some(Upload)),
            ("/home/u/public_html/images/a.php", Some(Image)),
            ("/home/u/public_html/theme/img/deep/a.PHP", Some(Image)),
            ("/home/u/public_html/wp-content/cache/a.php", Some(Cache)),
            ("/home/u/public_html/administrator/cache/a.php", Some(Cache)),
            // The outermost name decides.
            ("/home/u/public_html/wp-content/uploads/images/a.php", Some(Upload)),
            // Code belongs here.
            ("/home/u/public_html/wp-content/plugins/p/a.php", None),
            ("/home/u/public_html/lib/cache/a.php", None),
            ("/home/u/public_html/src/Images/a.php", None),
            ("/home/u/public_html/files/a.php", None),
            ("/home/u/public_html/vendor/v/p/assets/images/icon.svg.php", None),
            ("/home/u/public_html/wp-content/plugins/p/src/images/a.php", None),
            // Above the document root the names say nothing.
            ("/home/images/public_html/a.php", None),
            ("/var/www/uploads/a.php", None),
            ("uploads.php", None),
        ] {
            assert_eq!(codes(path, CODE), want.into_iter().collect::<Vec<_>>(), "{path}");
        }
        // By content, whatever the name; and not for a text that only mentions PHP.
        assert_eq!(codes("/s/uploads/a", CODE), [Upload]);
        assert_eq!(codes("/s/uploads/a.txt", b"write <?php echo 1;"), []);
        assert_eq!(codes("/s/uploads/a.php", b"<html><?php echo 1;"), [Upload]);
        assert_eq!(codes("/s/uploads/a.jpg", CODE), [Code::CodeWithImageExtension, Upload]);
        assert_eq!(examine("/s/sites/default/files/php/twig/a.php", CODE, None), Context::CompiledTemplate);
    }

    #[test]
    fn a_php_name_is_known_by_its_last_extension() {
        for p in ["x.php", "a/x.PHP", "x.phtml", "x.jpg.php5", ".php", "a.b/x.phar"] {
            assert!(php_name(p.as_bytes()), "{p}");
        }
        for p in ["", "php", "x.php.txt", "a.php/x", "x.phps", "x.", "x.php/"] {
            assert!(!php_name(p.as_bytes()), "{p}");
        }
        assert!(observed_place("wp-content/uploads/x.php") && observed_place("images/x.php"));
        // Compiled templates are only counted, never named.
        assert!(!observed_place("sites/a/files/php/x.php") && !observed_place("cache/x.php") && !observed_place("x.php"));
    }

    #[test]
    fn placeholders_cache_entries_and_value_files_run_no_code() {
        for body in [
            "",
            "no tag at all",
            "<?php",
            "<?php\n// Silence is golden.\n",
            "<?php # nothing ?>\n<html></html>",
            "<?php /* $x = 1; */ ?>",
            "<?php /** open",
            "<?php\ndefined('_JEXEC') or die;",
            "<?php defined( \"ABSPATH\" ) || exit;",
            "<?php \\defined('X') || exit(1);",
            "<?php if (!defined('ABSPATH')) { exit; }",
            "<?php if ( ! defined( 'ABSPATH' ) ) exit( 'No' ); // end",
            "<?php header('Location: ../'); exit;",
            "<?php http_response_code(403); header(\"X: y\"); die();",
            "<?php return array('a' => 1, 'b' => [true, null, -1.5], \"c\\\"\\$d\" => 'it\\'s');",
            "<?php return ['x'=>'$y'];",
            // Everything after an exit that always runs is data.
            "<?php die(\"Access Denied\"); ?>#x#a:1:{s:1:\"k\";} <?php echo 1;",
            "<?php exit; ?>\n<?= 1 ?> $x",
            "<?php exit(0); system('x');",
            "<?xml version='1.0'?><a/>",
            "<script>alert(1)</script><script language=\"javascript\"></script><scriptlanguage=php>",
        ] {
            assert!(!runs_code(body.as_bytes()), "{body}");
        }
    }

    #[test]
    fn everything_that_can_act_counts_as_code() {
        for body in [
            "<?php echo 1;",
            "<?= 1 ?>",
            "<? echo 1;",
            "<script language=\"php\">echo 1;</script>",
            "<b><SCRIPT\n Language = 'PHP' >echo 1;",
            "<?php /* */ ?><script language=php>echo 1;",
            "<?php $a = 1;",
            "<?php `x`;",
            "<?php include 'a.php';",
            "<?php 'f'('x');",
            "<?php ('f')('x');",
            "<?php ['f'][0]('x');",
            "<?php return ('f') /* */ ('x');",
            "<?php if ('f')('x');",
            "<?php 'x' |> 'f';",
            "<?php header(\"X: $v\");",
            "<?php header('X: ' . f());",
            "<?php \\f('x');",
            "<?php A::b();",
            "<?php #[A]\nfunction f() {}",
            "<?php <<<A\nx\nA;",
            "<?php 'open",
            // An exit that need not run, or that runs something itself.
            "<?php if (defined('X')) exit; echo 1;",
            "<?php if (defined('X')) { exit; } echo 1;",
            "<?php defined('X') or die; echo 1;",
            "<?php exit(f()); ",
            "<?php exit(\"$x\");",
            // Code hidden from a reader who stops at the comment.
            "<?php // comment ?><?php echo 1;",
            "<?php /* a */ echo 1; /* b */",
            "<?php ?> text <?php echo 1;",
        ] {
            assert!(runs_code(body.as_bytes()), "{body}");
        }
    }

    /// Any bytes: no panic, and examining a file twice gives the same answer.
    #[test]
    fn arbitrary_content_is_handled() {
        let alphabet: &[&[u8]] = &[
            b"<?php ",
            b"<?",
            b"?>",
            b"'",
            b"\"",
            b"\\",
            b"$",
            b"(",
            b")",
            b"{",
            b"}",
            b"[",
            b"]",
            b"/*",
            b"*/",
            b"//",
            b"#",
            b"\n",
            b"exit",
            b"die",
            b";",
            b"|",
            b"&",
            b"\xff",
            b"\0",
            b"1",
            b"a",
            b"GIF",
            b"#!/",
            b"\xef\xbb\xbf",
            b"<?=",
            b"<?xml",
        ];
        let mut x = 1u32;
        for _ in 0..20_000 {
            let mut body = Vec::new();
            for _ in 0..12 {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                body.extend_from_slice(alphabet[(x >> 16) as usize % alphabet.len()]);
            }
            for path in ["/s/uploads/a.php", "/s/a.gif"] {
                assert_eq!(examine(path, &body, None), examine(path, &body, None));
            }
        }
    }

    fn file(path: &str, body: &[u8]) -> FileResult {
        let mut f = FileResult::new(path.into(), false, 1, Disposition::Scanned, vec![], vec![], false, 0);
        f.path_bytes = path.as_bytes().to_vec();
        f.context = examine(path, body, None);
        f
    }

    fn detected(path: &str) -> FileResult {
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
        let mut f = FileResult::new(path.into(), false, 1, Disposition::Scanned, vec![], vec![finding], false, 0);
        (f.path_bytes, f.context) = (path.as_bytes().to_vec(), examine(path, CODE, None));
        f
    }

    fn sorted(mut v: Vec<FileResult>) -> Vec<FileResult> {
        v.sort_by(|a, b| a.path.cmp(&b.path));
        v
    }

    #[test]
    fn same_content_needs_two_sites() {
        let at = |site: &str, name: &str| file(&format!("/home/{site}/public_html/uploads/{name}"), CODE);
        let r = report(&sorted(vec![at("a", "1.php"), at("a", "2.php")]), Numbers::default(), false);
        assert_eq!((r.files_observed, r.same_content.len(), r.complete), (2, 0, true));
        let other = file("/home/c/public_html/uploads/x.php", b"<?php echo 2;");
        // A usual file has the same content too, but nothing was observed about it.
        let usual = file("/home/d/public_html/index.php", CODE);
        // No document root in the path: no site to compare.
        let no_site = file("/data/uploads/x.php", CODE);
        let r =
            report(&sorted(vec![at("a", "1.php"), at("a", "2.php"), at("b", "3.php"), other, usual, no_site]), Numbers::default(), false);
        let s = &r.same_content[0];
        assert_eq!((r.same_content.len(), s.files, s.sites, s.sites_omitted), (1, 3, 2, 0));
        let sites: Vec<_> = s.examples.iter().map(|e| (e.site.as_str(), e.files, e.path.path.as_str())).collect();
        assert_eq!(
            sites,
            [
                ("/home/a/public_html", 2, "/home/a/public_html/uploads/1.php"),
                ("/home/b/public_html", 1, "/home/b/public_html/uploads/3.php")
            ]
        );
    }

    #[test]
    fn a_detection_nearby_is_named_and_a_detection_of_the_file_itself_apart() {
        let r = report(
            &sorted(vec![detected("/s/uploads/bad.php"), file("/s/uploads/x.php", CODE), file("/s/uploads/y/z.php", CODE)]),
            Numbers::default(),
            false,
        );
        let v: Vec<_> = r.files.iter().map(|f| (f.path.path.as_str(), f.detected, f.detected_in_same_directory)).collect();
        assert_eq!(v, [("/s/uploads/bad.php", true, false), ("/s/uploads/x.php", false, true), ("/s/uploads/y/z.php", false, false)]);
    }

    #[test]
    fn every_limit_counts_what_it_leaves_out() {
        let mut v = Vec::new();
        for site in 0..5 {
            for n in 0..3 {
                v.push(file(&format!("/home/{site}/public_html/uploads/{n}.php"), format!("<?php echo {n};").as_bytes()));
            }
            v.push(detected(&format!("/home/{site}/public_html/bad.php")));
        }
        let v = sorted(v);
        let all = report(&v, Numbers::default(), false);
        assert_eq!((all.files.len(), all.same_content.len(), all.same_content[0].sites, all.complete), (15, 3, 5, true));
        let r = report_within(&v, Numbers::default(), false, Limits { files: 4, contents: 1, sites: 2, ..LIMITS });
        assert_eq!((r.files.len(), r.files_omitted, r.files_observed, r.counts["php_in_upload_directory"]), (4, 11, 15, 15));
        assert_eq!((r.same_content.len(), r.same_content_omitted), (1, 2));
        assert_eq!(
            (r.same_content[0].examples.len(), r.same_content[0].sites_omitted, r.complete),
            (2, 3, true),
            "a shorter list is complete"
        );
        let r = report_within(&v, Numbers::default(), false, Limits { places: 7, directories: 2, ..LIMITS });
        assert_eq!((r.files_not_compared, r.detections_not_compared, r.complete), (8, 3, false));
    }

    #[test]
    fn files_that_were_not_examined_are_counted_by_cause() {
        let mut cached = file("/s/uploads/a.php", CODE);
        (cached.context, cached.cache) = (Context::NotExamined, CacheUse::Hit);
        let error = FileResult::new("/s/b".into(), false, 1, Disposition::Error, vec![Reason::PermissionDenied], vec![], true, 0);
        let skipped = FileResult::new("/s/c".into(), false, 1, Disposition::Skipped, vec![Reason::Symlink], vec![], false, 0);
        let r = report(&[cached, error, skipped], Numbers::default(), false);
        assert_eq!((r.files_reused_from_cache, r.files_not_fully_read, r.files_examined, r.complete), (1, 1, 0, false));
        assert!(
            report(&[], Numbers::default(), false).complete && !report(&[], Numbers::default(), true).complete,
            "an interrupted scan is never complete"
        );
    }

    #[test]
    fn a_record_stays_small() {
        assert!(size_of::<Context>() <= 16 && size_of::<Facts>() <= 64);
    }
}
