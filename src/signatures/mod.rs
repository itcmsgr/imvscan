// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Signature import, strict parsing and deterministic per-record accounting across all formats
// Implements: ADR-038, ADR-041, SEC-003, SEC-009, SEC-017
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — loader and accounting implementation and format fixtures
// Assisted-by: Claude Code (Anthropic) — compact rule provenance table
// Assisted-by: Claude Code (Anthropic) — single-open, descriptor-checked source reads
// =============================================================================
//! Signature import, strict parsing and deterministic accounting (HLD §4.2,
//! ADR-038). Every input record ends in exactly one disposition:
//! non-rule line · supported (active) · unsupported · invalid · suppressed.
//! `duplicate_aliases` is a subset of supported (identity preserved, data shared).
//!
//! Formats are recognised by file name:
//! * ClamAV `.hdb` `.hsb` `.ndb` `.ldb`; LMD `md5v2.dat` `sha256v2.dat` `hex.dat` and
//!   `custom.{md5,sha256,hex}.dat`; YARA `.yar` `.yara`.
//! * Deferred (records counted, nothing loaded): `.ign` `.ign2` `.fp` `.sfp`
//!   `.ldu` `.mdb` `.msb` `.imp` `.pdb` `.gdb` `.wdb` `.cdb` `.idb`
//!   `.ftm` `.cbc` `.hdu` `.hsu` `.ndu`, LMD `csig.dat` `custom.csig.dat`.
//! * Containers (`.cvd` `.cld` `.cud`, LMD `compiled.yarc`): counted per file,
//!   not opened (extraction needs authorization, ADR-038).
//!
//! Line formats are parsed from a buffered stream, one line at a time, so memory
//! does not grow with the size of a source. `load_sources_verified` hashes each
//! source in that same read and returns a rule set only if every digest matches.

pub mod body;
pub mod exclusions;
pub mod hashdb;
pub mod logical;
pub mod ndb;
pub mod normalize;
#[cfg(feature = "yara-engine")]
pub mod yara;
#[cfg(feature = "yara-engine")]
mod yara_identity;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::governor::heavy::{Gate, Gated};
use crate::model::{Finding, FindingClass};

/// Metadata for one compiled detection rule (provenance, SEC-017), as resolved from a
/// [`RuleTable`] for a hit. `rule_id` is `source:line:name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMeta {
    pub rule_id: String,
    pub name: String,
    pub source: String,
    pub provider: String,
}

/// Provenance of every loaded hash and body rule, indexed by rule index, without a
/// per-rule allocation: the names of all rules in one string arena, per rule the start of
/// its name and its line number, and per run of consecutive rules from one source that
/// source's name and provider. Nothing here is on the matching path: a [`RuleMeta`] is
/// built from it only for a hit ([`RuleTable::get`]).
#[derive(Debug, Default)]
pub struct RuleTable {
    /// Rule names, concatenated in rule order.
    names: String,
    rules: Vec<RuleEntry>,
    /// Runs of consecutive rules with the same source and provider, by first rule index.
    sources: Vec<SourceRun>,
    /// A push did not fit (names over 4 GiB, more than 2^32 rules, a line number over
    /// 2^32); the load that built this table is refused.
    overflow: bool,
}

#[derive(Debug, Clone, Copy)]
struct RuleEntry {
    /// Start of the name in `names`; it ends where the next rule's name starts.
    name_start: u32,
    line: u32,
}

#[derive(Debug)]
struct SourceRun {
    first: u32,
    source: String,
    provider: String,
}

impl RuleTable {
    /// Add a rule (`line` of `source`, attributed to `provider`) and return its rule index,
    /// or `None` if the table cannot hold it (the table is then marked overflowed).
    pub fn push(&mut self, source: &str, provider: &str, line: usize, name: &str) -> Option<u32> {
        let fits = (u32::try_from(self.rules.len()).ok(), u32::try_from(self.names.len()).ok(), u32::try_from(line).ok());
        let (false, (Some(idx), Some(name_start), Some(line))) = (self.overflow, fits) else {
            self.overflow = true;
            return None;
        };
        if !self.sources.last().is_some_and(|r| r.source == source && r.provider == provider) {
            self.sources.push(SourceRun { first: idx, source: source.to_string(), provider: provider.to_string() });
        }
        self.names.push_str(name);
        self.rules.push(RuleEntry { name_start, line });
        Some(idx)
    }

    /// Replace the line number of rule `idx` (a parser that numbered lines within a slice).
    fn set_line(&mut self, idx: u32, line: usize) {
        match (self.rules.get_mut(idx as usize), u32::try_from(line)) {
            (Some(e), Ok(l)) => e.line = l,
            _ => self.overflow = true,
        }
    }

    /// The name of rule `idx`.
    pub fn name(&self, idx: u32) -> Option<&str> {
        let i = idx as usize;
        let start = self.rules.get(i)?.name_start as usize;
        let end = self.rules.get(i + 1).map_or(self.names.len(), |n| n.name_start as usize);
        self.names.get(start..end)
    }

    /// The provenance of rule `idx`, exactly as it was loaded.
    pub fn get(&self, idx: u32) -> Option<RuleMeta> {
        let line = self.rules.get(idx as usize)?.line;
        let name = self.name(idx)?;
        let run = self.sources.get(self.sources.partition_point(|r| r.first <= idx).checked_sub(1)?)?;
        Some(RuleMeta {
            rule_id: format!("{}:{}:{}", run.source, line, name),
            name: name.to_string(),
            source: run.source.clone(),
            provider: run.provider.clone(),
        })
    }

    /// Every rule's provenance, in rule-index order.
    pub fn iter(&self) -> impl Iterator<Item = RuleMeta> + '_ {
        (0..self.rules.len()).filter_map(|i| u32::try_from(i).ok().and_then(|i| self.get(i)))
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// True if a rule did not fit; a load must then be refused.
    pub fn overflowed(&self) -> bool {
        self.overflow
    }

    /// Heap bytes held by the table (name arena, per-rule entries, source runs).
    pub fn heap_bytes(&self) -> usize {
        let runs: usize = self.sources.iter().map(|r| r.source.capacity() + r.provider.capacity()).sum();
        self.names.capacity()
            + self.rules.capacity() * std::mem::size_of::<RuleEntry>()
            + self.sources.capacity() * std::mem::size_of::<SourceRun>()
            + runs
    }

    fn shrink_to_fit(&mut self) {
        self.names.shrink_to_fit();
        self.rules.shrink_to_fit();
        self.sources.shrink_to_fit();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Hdb,
    Hsb,
    Ndb,
    Ldb,
    LmdMd5,
    LmdSha256,
    LmdHex,
    Yara,
    /// Exclusion list (`ign`, `ign2`), ADR-041.
    Exclusion(&'static str),
    Deferred(&'static str),
    Container(&'static str),
}

impl Format {
    pub fn name(&self) -> &'static str {
        match self {
            Format::Hdb => "hdb",
            Format::Hsb => "hsb",
            Format::Ndb => "ndb",
            Format::Ldb => "ldb",
            Format::LmdMd5 => "lmd_md5",
            Format::LmdSha256 => "lmd_sha256",
            Format::LmdHex => "lmd_hex",
            Format::Yara => "yara",
            Format::Exclusion(n) | Format::Deferred(n) | Format::Container(n) => n,
        }
    }

    /// True for the formats an ordinary scan needs: executable rules and exclusion lists.
    /// Deferred formats and containers contribute accounting only.
    pub fn needed_at_scan(&self) -> bool {
        !matches!(self, Format::Deferred(_) | Format::Container(_))
    }

    /// Recognise a signature file by name. `None` = not a signature file.
    pub fn detect(path: &Path) -> Option<Format> {
        let file = path.file_name()?.to_str()?.to_ascii_lowercase();
        Some(match file.as_str() {
            "md5v2.dat" | "custom.md5.dat" => Format::LmdMd5,
            "sha256v2.dat" | "custom.sha256.dat" => Format::LmdSha256,
            "hex.dat" | "custom.hex.dat" => Format::LmdHex,
            "csig.dat" | "custom.csig.dat" => Format::Deferred("lmd_csig"),
            "compiled.yarc" => Format::Container("yarac"),
            _ => match file.rsplit_once('.')?.1 {
                "hdb" => Format::Hdb,
                "hsb" => Format::Hsb,
                "ndb" => Format::Ndb,
                "ldb" => Format::Ldb,
                "yar" | "yara" => Format::Yara,
                "ign" => Format::Exclusion("ign"),
                "ign2" => Format::Exclusion("ign2"),
                "fp" => Format::Deferred("fp"),
                "sfp" => Format::Deferred("sfp"),
                "ldu" => Format::Deferred("ldu"),
                "mdb" => Format::Deferred("mdb"),
                "msb" => Format::Deferred("msb"),
                "imp" => Format::Deferred("imp"),
                "pdb" => Format::Deferred("pdb"),
                "gdb" => Format::Deferred("gdb"),
                "wdb" => Format::Deferred("wdb"),
                "cdb" => Format::Deferred("cdb"),
                "idb" => Format::Deferred("idb"),
                "ftm" => Format::Deferred("ftm"),
                "cbc" => Format::Deferred("cbc"),
                "hdu" => Format::Deferred("hdu"),
                "hsu" => Format::Deferred("hsu"),
                "ndu" => Format::Deferred("ndu"),
                "cvd" => Format::Container("cvd"),
                "cld" => Format::Container("cld"),
                "cud" => Format::Container("cud"),
                _ => return None,
            },
        })
    }
}

/// Accounting for one input source (one file of one provider).
/// Deserializable so that a generation's compile-time accounting can be reused.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceCoverage {
    pub provider: String,
    pub source: String,
    pub format: String,
    /// Line-based formats: physical lines. YARA: declared rules.
    pub physical_lines: u64,
    pub non_rule_lines: u64,
    /// Active rules (loaded and executable).
    pub native_supported: u64,
    /// Subset of `native_supported` sharing compiled data with an earlier identical rule.
    pub duplicate_aliases: u64,
    /// Valid rules removed by an exclusion list (ADR-041).
    pub suppressed: u64,
    /// Exclusion-list sources only: valid exclusion entries.
    pub exclusion_entries: u64,
    pub unsupported: BTreeMap<String, u64>,
    pub invalid: BTreeMap<String, u64>,
    pub original_bytes: u64,
    pub parse_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SourceCoverage {
    pub fn new(provider: &str, source: &Path, format: Format) -> Self {
        SourceCoverage { provider: provider.into(), source: display_name(source), format: format.name().into(), ..Default::default() }
    }
    pub fn unsupported(&mut self, reason: &str) {
        *self.unsupported.entry(reason.into()).or_default() += 1;
    }
    pub fn unsupported_n(&mut self, reason: &str, n: u64) {
        if n > 0 {
            *self.unsupported.entry(reason.into()).or_default() += n;
        }
    }
    pub fn invalid(&mut self, reason: &str) {
        *self.invalid.entry(reason.into()).or_default() += 1;
    }
    pub fn invalid_n(&mut self, reason: &str, n: u64) {
        if n > 0 {
            *self.invalid.entry(reason.into()).or_default() += n;
        }
    }
    pub fn unsupported_total(&self) -> u64 {
        self.unsupported.values().sum()
    }
    pub fn invalid_total(&self) -> u64 {
        self.invalid.values().sum()
    }
    /// Received records (everything that is not a comment/blank line).
    /// Rule records received (exclusion-list entries are not rules).
    pub fn received(&self) -> u64 {
        self.physical_lines.saturating_sub(self.non_rule_lines + self.exclusion_entries)
    }
    /// Every record has exactly one disposition (SEC-003).
    pub fn reconciles(&self) -> bool {
        self.physical_lines
            == self.non_rule_lines
                + self.native_supported
                + self.suppressed
                + self.exclusion_entries
                + self.unsupported_total()
                + self.invalid_total()
    }
}

/// Totals for a group (provider or format).
#[derive(Debug, Default, Clone, Serialize)]
pub struct GroupTotals {
    pub rules_received: u64,
    pub rules_supported: u64,
    pub rules_unsupported: u64,
    pub rules_invalid: u64,
    pub rules_duplicate: u64,
    pub rules_suppressed: u64,
    /// Exclusion-list entries (not rules).
    pub exclusion_entries: u64,
    /// Active = supported (eligible, loaded). Equal to supported in P1.
    pub rules_active: u64,
    pub feed_size_bytes: u64,
    pub parse_ms: u64,
    /// Share of received records that are executable — format support, NOT detection effectiveness.
    pub format_support_pct: f64,
}

impl GroupTotals {
    fn add(&mut self, s: &SourceCoverage) {
        self.rules_received += s.received();
        // Supported = the engine can execute it; suppressed rules are supported but not active.
        self.rules_supported += s.native_supported + s.suppressed;
        self.rules_active += s.native_supported;
        self.rules_unsupported += s.unsupported_total();
        self.rules_invalid += s.invalid_total();
        self.rules_duplicate += s.duplicate_aliases;
        self.rules_suppressed += s.suppressed;
        self.exclusion_entries += s.exclusion_entries;
        self.feed_size_bytes += s.original_bytes;
        self.parse_ms += s.parse_ms;
    }
    fn finish(&mut self) {
        self.format_support_pct =
            if self.rules_received == 0 { 0.0 } else { (self.rules_supported as f64 * 1000.0 / self.rules_received as f64).round() / 10.0 };
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CoverageReport {
    pub sources: Vec<SourceCoverage>,
    pub by_provider: BTreeMap<String, GroupTotals>,
    pub by_format: BTreeMap<String, GroupTotals>,
    /// Files in a rules directory that are not a recognised signature format.
    pub ignored_files: Vec<String>,
    /// Exclusion lists: policy, applied suppressions with attribution (ADR-041).
    pub exclusions: exclusions::ExclusionReport,
    pub totals: CoverageTotals,
    pub reconciled: bool,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CoverageTotals {
    pub hash_rules: u64,
    pub pattern_rules: u64,
    pub yara_rules: u64,
    pub unsupported: u64,
    pub invalid: u64,
    pub suppressed: u64,
    /// Anchor quality of the compiled body signatures (aggregate counts only).
    pub anchor_quality: body::AnchorQuality,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct LoadTimings {
    pub parse_ms: u64,
    pub ac_build_ms: u64,
    pub yara_compile_ms: u64,
}

pub struct RuleSet {
    pub meta: RuleTable,
    pub hashes: hashdb::HashIndex,
    /// Body rules matched on the bytes of the file.
    pub patterns: body::BodySet,
    /// Body rules matched on the normalised text view only ([`normalize::text`]).
    pub text_patterns: body::BodySet,
    /// Body rules matched on the normalised HTML views only ([`normalize::html`]).
    pub html_patterns: body::BodySet,
    #[cfg(feature = "yara-engine")]
    pub yara: Option<yara::YaraRules>,
    pub coverage: CoverageReport,
    pub timings: LoadTimings,
    /// SHA-256 (hex) of the rule files of this installation (see `Reason::OwnRuleFile`).
    pub own_files: std::collections::BTreeSet<String>,
    /// The sources whose rules are not for malware. Every other source is.
    pub other_sources: Vec<OtherSource>,
    /// The words of a provider in the names of its rules that say the same about one rule of a malware source.
    pub other_names: Vec<OtherName>,
}

/// Rules of a provider that are not for malware by their name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherName {
    pub provider: String,
    pub name: crate::feeds::databases::RuleName,
}

/// A source whose matches are no detections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherSource {
    pub provider: String,
    pub source: String,
    pub class: FindingClass,
    /// A match counts only in mail.
    pub mail_only: bool,
}

impl RuleSet {
    fn other_source(&self, provider: &str, source: &str) -> Option<&OtherSource> {
        self.other_sources.iter().find(|o| o.provider == provider && o.source == source)
    }

    /// The class of the source decides; in a source for malware also a word in the name of the rule.
    pub fn class_of(&self, provider: &str, source: &str, rule: &str) -> FindingClass {
        if let Some(o) = self.other_source(provider, source) {
            return o.class;
        }
        let own = self.other_names.iter().find(|n| n.provider == provider && n.name.matches(rule));
        own.map_or(FindingClass::Malware, |n| FindingClass::of_category(Some(&n.name.category)))
    }

    /// The match counts only if the content is mail.
    pub fn mail_only(&self, f: &Finding) -> bool {
        self.other_source(&f.provider, &f.source).is_some_and(|o| o.mail_only)
    }
}

pub fn display_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.to_string_lossy().into_owned())
}

/// Maximum size of one signature file accepted by the importer (bounded input, SEC-009).
pub const MAX_RULE_FILE: u64 = 1024 * 1024 * 1024;

#[derive(Debug)]
pub struct LoadError(pub String);
impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One input file attributed to a provider.
#[derive(Debug, Clone)]
pub struct Source {
    pub provider: String,
    pub path: PathBuf,
    pub format: Format,
}

/// Sources of a plain rules directory (non-recursive, sorted), attributed to `provider`.
pub fn dir_sources(dir: &Path, provider: &str) -> Result<(Vec<Source>, Vec<String>), LoadError> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| LoadError(format!("cannot read rules directory {}: {e}", dir.display())))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| crate::platform::names_regular_file(p))
        .collect();
    entries.sort();
    let mut sources = Vec::new();
    let mut ignored = Vec::new();
    for path in entries {
        match Format::detect(&path) {
            Some(format) => sources.push(Source { provider: provider.into(), path, format }),
            None => ignored.push(display_name(&path)),
        }
    }
    Ok((sources, ignored))
}

/// Load a plain rules directory as provider `local` (development / custom rules).
pub fn load_dir(dir: &Path) -> Result<RuleSet, LoadError> {
    let (sources, ignored) = dir_sources(dir, "local")?;
    load_sources(&sources, ignored, &BTreeSet::new())
}

/// Expected identity of a source (size and lowercase hex SHA-256), taken from a verified
/// generation manifest. A source loaded with an expectation is hashed while it is parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub size: u64,
    pub sha256: String,
}

/// Failure of `load_sources_verified`. Either way no rule set is returned.
#[derive(Debug)]
pub enum VerifiedLoadError {
    /// `sources[i]` does not match its expected size or digest.
    Mismatch(usize),
    Load(LoadError),
}
impl std::fmt::Display for VerifiedLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifiedLoadError::Mismatch(i) => write!(f, "source #{i} does not match its expected digest"),
            VerifiedLoadError::Load(e) => e.fmt(f),
        }
    }
}
impl From<LoadError> for VerifiedLoadError {
    fn from(e: LoadError) -> Self {
        VerifiedLoadError::Load(e)
    }
}
impl From<String> for VerifiedLoadError {
    fn from(e: String) -> Self {
        VerifiedLoadError::Load(LoadError(e))
    }
}

/// Counts the bytes it passes through and, if asked, hashes them (SHA-256).
struct Hashing<R> {
    inner: R,
    hasher: Option<Sha256>,
    bytes: u64,
}
impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if let Some(h) = &mut self.hasher {
            h.update(&buf[..n]);
        }
        self.bytes += n as u64;
        Ok(n)
    }
}

/// Buffer of the streaming reader. Memory per source is this plus the longest line.
const READ_BUF: usize = 256 * 1024;

/// One open source: a single sequential read serves parsing and verification.
struct Opened<'a> {
    r: BufReader<Hashing<Gated<'a, std::fs::File>>>,
    /// Size of the opened file (fstat), not of whatever the path names later.
    len: u64,
    src: &'a Source,
}

impl<'a> Opened<'a> {
    /// Open the source once ([`crate::platform::open_regular`]: a regular file, checked on
    /// the descriptor). Its size, its digest and the parsed content all come from this
    /// descriptor; the path is never opened again.
    fn open(src: &'a Source, hash: bool, gate: &'a Gate) -> Result<Self, LoadError> {
        let ctx = |e: std::io::Error| LoadError(format!("{}: {e}", src.path.display()));
        let f = crate::platform::open_regular(&src.path, false).map_err(|e| ctx(e.into()))?;
        let len = crate::platform::file_len(&f).map_err(ctx)?;
        let inner = Hashing { inner: gate.reads(f), hasher: hash.then(Sha256::new), bytes: 0 };
        Ok(Opened { r: BufReader::with_capacity(READ_BUF, inner), len, src })
    }

    fn err(&self, e: std::io::Error) -> LoadError {
        LoadError(format!("{}: {e}", self.src.path.display()))
    }

    /// Read the rest of a source consumed whole. At most `MAX_RULE_FILE` bytes are taken:
    /// a file that grew past the limit after its size was checked is refused, not read.
    fn read_all(&mut self) -> Result<Vec<u8>, LoadError> {
        let mut v = Vec::new();
        (&mut self.r).take(MAX_RULE_FILE + 1).read_to_end(&mut v).map_err(|e| self.err(e))?;
        if v.len() as u64 > MAX_RULE_FILE {
            return Err(LoadError(format!("{}: exceeds {MAX_RULE_FILE} bytes", self.src.path.display())));
        }
        Ok(v)
    }

    /// Call `f(line_number, line)` for every line, read from the buffered stream.
    /// `line` keeps its line terminator; a final line without one gets `\n` appended,
    /// so a line is always a complete one-line input for the per-format parsers.
    /// Line numbers and line boundaries are those of `lines()` over the whole file.
    fn for_each_line(&mut self, f: &mut dyn FnMut(usize, &[u8])) -> Result<(), LoadError> {
        let mut buf = Vec::with_capacity(4096);
        let mut lineno = 0;
        loop {
            buf.clear();
            if self.r.read_until(b'\n', &mut buf).map_err(|e| self.err(e))? == 0 {
                return Ok(());
            }
            lineno += 1;
            if buf.last() != Some(&b'\n') {
                buf.push(b'\n');
            }
            f(lineno, &buf);
        }
    }

    /// Read to the end and compare size and digest with `expect` (`None`: nothing to check).
    /// Must be called before anything parsed from this source is used.
    fn finish(mut self, i: usize, expect: Option<&Expected>) -> Result<(), VerifiedLoadError> {
        let Some(exp) = expect else { return Ok(()) };
        std::io::copy(&mut self.r, &mut std::io::sink()).map_err(|e| self.err(e))?;
        let inner = self.r.into_inner();
        let digest: String = inner.hasher.map(|h| h.finalize().iter().map(|b| format!("{b:02x}")).collect()).unwrap_or_default();
        if inner.bytes != exp.size || digest != exp.sha256 { Err(VerifiedLoadError::Mismatch(i)) } else { Ok(()) }
    }
}

/// Strip the line terminator (`\n`, then `\r`) as `lines()` does.
fn content(line: &[u8]) -> &[u8] {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    l.strip_suffix(b"\r").unwrap_or(l)
}

fn count_record(line: &[u8], cov: &mut SourceCoverage, reason: &str) {
    let line = content(line);
    cov.physical_lines += 1;
    if line.iter().all(u8::is_ascii_whitespace) || line.first() == Some(&b'#') {
        cov.non_rule_lines += 1;
    } else {
        cov.unsupported(reason);
    }
}

type Keep<'k> = dyn FnMut(usize, &[u8], &str) -> bool + 'k;

/// Run a whole-slice line parser on one line (`line` = one complete line with its terminator).
/// The parsers number lines from 1 within the slice they get, so the file line number is
/// passed to `keep` and restored in the rule identifier (`source:line:name`) of the rule
/// the line produced, if any. Each line yields at most one rule.
fn parse_one_line(
    lineno: usize,
    line: &[u8],
    meta: &mut RuleTable,
    keep: &mut Keep<'_>,
    parse: impl FnOnce(&[u8], &mut RuleTable, &mut Keep<'_>),
) {
    let before = meta.len();
    parse(line, meta, &mut |_: usize, l: &[u8], n: &str| keep(lineno, l, n));
    if meta.len() > before {
        meta.set_line(before as u32, lineno);
    }
}

/// Load and compile `sources`. Deterministic: sources are processed in the given order,
/// except that exclusion lists (`.ign`/`.ign2`) are parsed first (ClamAV load order).
/// `global_exclusions`: providers whose exclusion entries apply to every provider
/// (administrator policy); all others are provider-scoped. A malformed exclusion
/// list fails the whole load (fail closed). Not for a job that has to wait: that is [`load_sources_verified`].
pub fn load_sources(sources: &[Source], ignored_files: Vec<String>, global_exclusions: &BTreeSet<String>) -> Result<RuleSet, LoadError> {
    let expect = vec![None; sources.len()];
    load_sources_verified(sources, &expect, ignored_files, global_exclusions, &Gate::open()).map_err(|e| match e {
        VerifiedLoadError::Load(e) => e,
        mismatch => LoadError(mismatch.to_string()),
    })
}

/// `load_sources`, with every source that has an expectation (`expect[i]`) verified in the
/// same single read that parses it: a source is streamed line by line through a hashing
/// reader, so neither verification nor parsing holds a whole file in memory (YARA and
/// exclusion lists, which are consumed whole, are verified before they are used).
///
/// The rule set under construction is the staging structure: it is returned only after
/// every expected source has been read to its end and matched its size and digest. On any
/// mismatch (`VerifiedLoadError::Mismatch`) or error it is dropped, so nothing from a
/// mismatching source can take effect.
pub fn load_sources_verified(
    sources: &[Source],
    expect: &[Option<Expected>],
    ignored_files: Vec<String>,
    global_exclusions: &BTreeSet<String>,
    gate: &Gate,
) -> Result<RuleSet, VerifiedLoadError> {
    if expect.len() != sources.len() {
        return Err(LoadError(format!("{} expectations for {} sources", expect.len(), sources.len())).into());
    }
    let mut meta = RuleTable::default();
    // (first rule index, position in coverage.sources) per parsed line-format source, to
    // count each duplicate hash rule against the source it came from.
    let mut rule_ranges: Vec<(usize, usize)> = Vec::new();
    let mut hashes = hashdb::HashBuilder::default();
    let mut patterns = body::BodyBuilders::default();
    #[cfg(feature = "yara-engine")]
    let mut yara_files: Vec<(usize, &Source)> = Vec::new();
    let mut coverage = CoverageReport { ignored_files, ..Default::default() };
    let mut excl = exclusions::Exclusions::new(global_exclusions);
    let t_parse = Instant::now();
    for (i, src) in sources.iter().enumerate().filter(|(_, s)| matches!(s.format, Format::Exclusion(_))) {
        let t = Instant::now();
        let mut cov = SourceCoverage::new(&src.provider, &src.path, src.format);
        let mut o = Opened::open(src, expect[i].is_some(), gate)?;
        if o.len > MAX_RULE_FILE {
            return Err(LoadError(format!("{}: exclusion list exceeds {MAX_RULE_FILE} bytes", src.path.display())).into());
        }
        cov.original_bytes = o.len;
        // Exclusion lists are small and applied atomically: read whole, verify, then parse.
        let bytes = o.read_all()?;
        o.finish(i, expect[i].as_ref())?;
        excl.parse(&bytes, &mut cov).map_err(|e| {
            LoadError(format!("{} (provider {}): malformed exclusion list, {e}; load refused", src.path.display(), src.provider))
        })?;
        cov.parse_ms = t.elapsed().as_millis() as u64;
        coverage.sources.push(cov);
    }
    for (i, src) in sources.iter().enumerate().filter(|(_, s)| !matches!(s.format, Format::Exclusion(_))) {
        let t = Instant::now();
        let exp = expect[i].as_ref();
        let mut cov = SourceCoverage::new(&src.provider, &src.path, src.format);
        #[cfg(feature = "yara-engine")]
        if src.format == Format::Yara {
            yara_files.push((i, src));
            continue;
        }
        let mut o = Opened::open(src, exp.is_some(), gate)?;
        cov.original_bytes = o.len;
        if let Format::Container(_) = src.format {
            o.finish(i, exp)?;
            cov.physical_lines = 1;
            cov.unsupported("container_not_extracted");
            coverage.sources.push(cov);
            continue;
        }
        if src.format == Format::Yara {
            o.finish(i, exp)?;
            cov.physical_lines = 1;
            cov.unsupported_n("yara_engine_not_built", 1);
            coverage.sources.push(cov);
            continue;
        }
        if o.len > MAX_RULE_FILE {
            o.finish(i, exp)?;
            cov.physical_lines = 1;
            cov.invalid("file_too_large");
            cov.error = Some(format!("file exceeds {MAX_RULE_FILE} bytes"));
            coverage.sources.push(cov);
            continue;
        }
        let (provider, source) = (cov.provider.clone(), cov.source.clone());
        let mut keep_fn = |lineno: usize, line: &[u8], name: &str| excl.keep(&provider, &format!("{source}:{lineno}:{name}"), name, line);
        let keep: &mut Keep<'_> = &mut keep_fn;
        let (cov_ref, h, p) = (&mut cov, &mut hashes, &mut patterns);
        let deferred_reason = match src.format {
            Format::Deferred(n) => format!("format_deferred_{n}"),
            _ => String::new(),
        };
        rule_ranges.push((meta.len(), coverage.sources.len()));
        o.for_each_line(&mut |lineno, line| match src.format {
            Format::Hdb | Format::Hsb => hashdb::parse_line(lineno, content(line), hashdb::Family::ClamAv, cov_ref, h, &mut meta, keep),
            Format::LmdMd5 => hashdb::parse_line(lineno, content(line), hashdb::Family::Md5, cov_ref, h, &mut meta, keep),
            Format::LmdSha256 => hashdb::parse_line(lineno, content(line), hashdb::Family::Sha256, cov_ref, h, &mut meta, keep),
            Format::Ndb => parse_one_line(lineno, line, &mut meta, keep, |l, m, k| ndb::parse_ndb(l, cov_ref, p, m, k)),
            Format::Ldb => parse_one_line(lineno, line, &mut meta, keep, |l, m, k| logical::parse_ldb(l, cov_ref, p, m, k)),
            Format::LmdHex => parse_one_line(lineno, line, &mut meta, keep, |l, m, k| ndb::parse_lmd_hex(l, cov_ref, &mut p.raw, m, k)),
            Format::Deferred(_) => count_record(line, cov_ref, &deferred_reason),
            // Handled above; never streamed.
            Format::Yara | Format::Container(_) | Format::Exclusion(_) => {}
        })?;
        o.finish(i, exp)?;
        if meta.overflowed() {
            return Err(LoadError(format!("{}: rule table capacity exceeded; load refused", src.path.display())).into());
        }
        cov.parse_ms = t.elapsed().as_millis() as u64;
        coverage.sources.push(cov);
    }
    let parse_ms = t_parse.elapsed().as_millis() as u64;

    let t_ac = Instant::now();
    let automaton = |b: body::BodyBuilder| b.build().map_err(|e| LoadError(format!("pattern automaton: {e}")));
    let (patterns, text_patterns, html_patterns) = (automaton(patterns.raw)?, automaton(patterns.text)?, automaton(patterns.html)?);
    let ac_build_ms = t_ac.elapsed().as_millis() as u64;
    let (hashes, dups) = hashes.build();
    count_duplicates(&dups, &rule_ranges, &mut coverage.sources);
    meta.shrink_to_fit();

    #[cfg(feature = "yara-engine")]
    let (yara_rules, yara_compile_ms) = {
        let t = Instant::now();
        let r = if yara_files.is_empty() {
            None
        } else {
            let files: Vec<&Source> = yara_files.iter().map(|(_, s)| *s).collect();
            let mut read = |j: usize, src: &Source| -> Result<yara::YaraText, VerifiedLoadError> {
                let Some(&(i, _)) = yara_files.get(j) else {
                    return Err(LoadError(format!("{}: not a YARA input of this load", src.path.display())).into());
                };
                let Some(exp) = expect[i].as_ref() else { return Ok(yara::read_text(&src.path, gate)) };
                // A verified source must be present and readable; it is verified before compilation.
                let mut o = Opened::open(src, true, gate)?;
                if o.len > MAX_RULE_FILE {
                    o.finish(i, Some(exp))?;
                    return Ok(yara::YaraText { original_bytes: 0, text: Err("file_too_large".into()) });
                }
                let len = o.len;
                let bytes = o.read_all()?;
                o.finish(i, Some(exp))?;
                Ok(yara::YaraText { original_bytes: len, text: String::from_utf8(bytes).map_err(|_| "not_utf8".to_string()) })
            };
            Some(yara::compile_with(&files, &mut coverage.sources, &mut excl, &mut read)?)
        };
        (r, t.elapsed().as_millis() as u64)
    };
    #[cfg(not(feature = "yara-engine"))]
    let yara_compile_ms = 0;

    coverage.totals.anchor_quality = patterns.anchor_quality().clone();
    coverage.totals.anchor_quality.add(text_patterns.anchor_quality());
    coverage.totals.anchor_quality.add(html_patterns.anchor_quality());
    coverage.exclusions = excl.finish();
    coverage.recompute();

    Ok(RuleSet {
        meta,
        hashes,
        patterns,
        text_patterns,
        html_patterns,
        #[cfg(feature = "yara-engine")]
        yara: yara_rules,
        coverage,
        timings: LoadTimings { parse_ms, ac_build_ms, yara_compile_ms },
        own_files: Default::default(),
        other_sources: Vec::new(),
        other_names: Vec::new(),
    })
}

impl CoverageReport {
    /// Recompute totals, per-provider and per-format groups and reconciliation from `sources`.
    pub fn recompute(&mut self) {
        // The matcher's anchor accounting is not derived from the sources; keep it.
        let mut totals = CoverageTotals { anchor_quality: std::mem::take(&mut self.totals.anchor_quality), ..Default::default() };
        self.by_provider.clear();
        self.by_format.clear();
        for s in &self.sources {
            match s.format.as_str() {
                "hdb" | "hsb" | "lmd_md5" | "lmd_sha256" => totals.hash_rules += s.native_supported,
                "ndb" | "ldb" | "lmd_hex" => totals.pattern_rules += s.native_supported,
                "yara" => totals.yara_rules += s.native_supported,
                _ => {}
            }
            totals.unsupported += s.unsupported_total();
            totals.invalid += s.invalid_total();
            totals.suppressed += s.suppressed;
            self.by_provider.entry(s.provider.clone()).or_default().add(s);
            self.by_format.entry(s.format.clone()).or_default().add(s);
        }
        self.by_provider.values_mut().for_each(GroupTotals::finish);
        self.by_format.values_mut().for_each(GroupTotals::finish);
        self.reconciled = self.sources.iter().all(SourceCoverage::reconciles);
        self.totals = totals;
    }
}

/// Add each duplicate hash rule (by rule index) to `duplicate_aliases` of its source.
/// `ranges` = (first rule index, position in `sources`) per source, in rule order.
fn count_duplicates(dups: &[u32], ranges: &[(usize, usize)], sources: &mut [SourceCoverage]) {
    for &d in dups {
        let at = ranges.partition_point(|&(first, _)| first <= d as usize);
        if let Some(cov) = at.checked_sub(1).and_then(|k| ranges.get(k)).and_then(|&(_, pos)| sources.get_mut(pos)) {
            cov.duplicate_aliases += 1;
        }
    }
}

/// Iterate lines of a signature file, yielding (1-based line number, line without CR/LF).
pub(crate) fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let empty = bytes.is_empty();
    body.split(|b| *b == b'\n').filter(move |_| !empty).enumerate().map(|(i, l)| (i + 1, l.strip_suffix(b"\r").unwrap_or(l)))
}

pub(crate) fn parse_hex(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return None;
    }
    s.chunks(2)
        .map(|p| {
            let h = (p[0] as char).to_digit(16)?;
            let l = (p[1] as char).to_digit(16)?;
            Some((h * 16 + l) as u8)
        })
        .collect()
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    struct Dir(PrivateDir);
    impl Dir {
        fn new(tag: &str) -> Self {
            let d = PrivateDir::new(tag);
            Dir(d)
        }
        fn w(&self, name: &str, data: &[u8]) {
            std::fs::write(self.0.join(name), data).unwrap();
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    type Ident = (String, String, String, String);

    struct Reference {
        meta: Vec<Ident>,
        covs: Vec<serde_json::Value>,
        excl: serde_json::Value,
        hashes: usize,
        sigs: usize,
    }

    /// The previous whole-file loader for line formats, kept as the reference.
    fn whole_file_reference(sources: &[Source]) -> Reference {
        let mut meta = RuleTable::default();
        let mut hashes = hashdb::HashBuilder::default();
        let mut patterns = body::BodyBuilders::default();
        let mut excl = exclusions::Exclusions::new(&BTreeSet::new());
        let mut covs = Vec::new();
        for src in sources.iter().filter(|s| matches!(s.format, Format::Exclusion(_))) {
            let mut cov = SourceCoverage::new(&src.provider, &src.path, src.format);
            let bytes = std::fs::read(&src.path).unwrap();
            cov.original_bytes = bytes.len() as u64;
            excl.parse(&bytes, &mut cov).unwrap();
            covs.push(cov);
        }
        for src in sources.iter().filter(|s| !matches!(s.format, Format::Exclusion(_))) {
            let mut cov = SourceCoverage::new(&src.provider, &src.path, src.format);
            let bytes = std::fs::read(&src.path).unwrap();
            cov.original_bytes = bytes.len() as u64;
            let (provider, source) = (cov.provider.clone(), cov.source.clone());
            let mut keep_fn =
                |lineno: usize, line: &[u8], name: &str| excl.keep(&provider, &format!("{source}:{lineno}:{name}"), name, line);
            let keep_all = &mut keep_fn;
            match src.format {
                Format::Hdb | Format::Hsb => hashdb::parse(&bytes, hashdb::Family::ClamAv, &mut cov, &mut hashes, &mut meta, keep_all),
                Format::LmdMd5 => hashdb::parse(&bytes, hashdb::Family::Md5, &mut cov, &mut hashes, &mut meta, keep_all),
                Format::LmdSha256 => hashdb::parse(&bytes, hashdb::Family::Sha256, &mut cov, &mut hashes, &mut meta, keep_all),
                Format::Ndb => ndb::parse_ndb(&bytes, &mut cov, &mut patterns, &mut meta, keep_all),
                Format::Ldb => logical::parse_ldb(&bytes, &mut cov, &mut patterns, &mut meta, keep_all),
                Format::LmdHex => ndb::parse_lmd_hex(&bytes, &mut cov, &mut patterns.raw, &mut meta, keep_all),
                Format::Deferred(n) => {
                    for (_, line) in lines(&bytes) {
                        cov.physical_lines += 1;
                        if line.iter().all(u8::is_ascii_whitespace) || line.first() == Some(&b'#') {
                            cov.non_rule_lines += 1;
                        } else {
                            cov.unsupported(&format!("format_deferred_{n}"));
                        }
                    }
                }
                _ => unreachable!("not in the fixture"),
            }
            covs.push(cov);
        }
        let set = patterns.raw.build().unwrap();
        let (hashes, dups) = hashes.build();
        // Each duplicate counts against the source of its rule (fixture file names are unique).
        for d in dups {
            let src = meta.get(d).unwrap().source;
            covs.iter_mut().find(|c| c.source == src).unwrap().duplicate_aliases += 1;
        }
        Reference {
            meta: meta.iter().map(|m| (m.rule_id, m.name, m.source, m.provider)).collect(),
            covs: covs.iter().map(cov_json).collect(),
            excl: serde_json::to_value(excl.finish()).unwrap(),
            hashes: hashes.len(),
            sigs: set.sig_count(),
        }
    }

    fn cov_json(c: &SourceCoverage) -> serde_json::Value {
        let mut c = c.clone();
        c.parse_ms = 0;
        serde_json::to_value(c).unwrap()
    }

    /// Fixture with the line-format edge cases: CRLF, blank and whitespace-only lines,
    /// comments, invalid and non-UTF-8 lines, duplicates, no final newline, empty files.
    fn fixture(d: &Dir) -> Vec<Source> {
        let md5 = |s: &str| format!("{:032x}", s.len() as u128 * 0x1234_5678_9abc_def1);
        d.w("a.ign2", b"# exclusions\nSig.Suppressed\n");
        let mut hdb = format!(
            "# comment\r\n{}:10:Hash.One\r\n\n   \n{}:20:Sig.Suppressed\nnot-a-rule\n{}:10:Hash.Dup\n",
            md5("a"),
            md5("bb"),
            md5("a")
        )
        .into_bytes();
        hdb.extend_from_slice(b"\xff\xfe:1:Bad\n");
        hdb.extend_from_slice(format!("{}:*:Hash.Wild:73\n{}:30:Hash.Last", md5("ccc"), md5("dddd")).as_bytes());
        d.w("a.hdb", &hdb);
        d.w(
            "b.hsb",
            format!(
                "{}:5:Sha.One\n{}:6:Sha.Max:1:2\n{}:7:Hsb.Md5:73\n{}:*:Hsb.Md5.Wild:73\n{}: +8:Hsb.Sha1\n{} :9:Bad.Space\n",
                "ab".repeat(32),
                "cd".repeat(20),
                md5("eeeee"),
                md5("ffffff"),
                "ef".repeat(20),
                md5("g")
            )
            .as_bytes(),
        );
        d.w(
            "c.ndb",
            format!(
                "Body.One:0:*:{}\r\nBody.Two:0:*:{}\nBody.Pe:1:*:{}\n\nBad.Hex:0:*:zz\nBody.Three:0:*:{}",
                hex(b"MARKER-ONE"),
                hex(b"MARKER-TWO"),
                hex(b"MARKER-PE"),
                hex(b"MARKER-THREE")
            )
            .as_bytes(),
        );
        d.w("hex.dat", format!("{}:Lmd.Hex.One\n\n{}:Lmd.Hex.Two\n", hex(b"LMD-ONE"), hex(b"LMD-TWO")).as_bytes());
        d.w("d.ldb", b"Logical.One;Target:0;0;41424344\n# c\n\nLogical.Two;Target:0;0;45464748");
        d.w("e.ndb", b"");
        d.w("f.mdb", b"\n");
        let (sources, ignored) = dir_sources(&d.0, "local").unwrap();
        assert!(ignored.is_empty());
        sources
    }

    #[test]
    fn streamed_parse_equals_whole_file_parse() {
        let d = Dir::new("diff");
        let sources = fixture(&d);
        let Reference { meta, covs, excl, hashes, sigs } = whole_file_reference(&sources);
        let rs = load_sources(&sources, Vec::new(), &BTreeSet::new()).unwrap();
        let got: Vec<Ident> = rs.meta.iter().map(|m| (m.rule_id, m.name, m.source, m.provider)).collect();
        assert_eq!(got, meta, "rule identities, order and line numbers");
        assert!(got.iter().any(|m| m.0 == "a.hdb:10:Hash.Last"), "line numbers are file line numbers: {got:?}");
        assert_eq!(rs.coverage.sources.iter().map(cov_json).collect::<Vec<_>>(), covs, "per-source accounting");
        assert_eq!(serde_json::to_value(&rs.coverage.exclusions).unwrap(), excl, "exclusions applied with file line numbers");
        assert_eq!(rs.hashes.len(), hashes);
        assert_eq!(rs.patterns.sig_count(), sigs);
        assert!(rs.coverage.reconciled);
        assert!(rs.coverage.sources.iter().any(|c| c.suppressed == 1), "the exclusion took effect");
        assert_eq!(rs.coverage.sources.iter().map(|c| c.duplicate_aliases).sum::<u64>(), 1, "the duplicate hash row is counted once");
        // Same matches as the reference automaton on a buffer holding every pattern.
        let mut out = Vec::new();
        rs.patterns.matches(b"..MARKER-ONE..MARKER-TWO..MARKER-THREE..LMD-ONE..LMD-TWO..MARKER-PE..", &mut out).unwrap();
        out.sort();
        let names: Vec<&str> = out.iter().map(|&i| rs.meta.name(i).unwrap()).collect();
        assert_eq!(names, ["Body.One", "Body.Two", "Body.Three", "Lmd.Hex.One", "Lmd.Hex.Two"]);
    }

    fn digest(p: &Path) -> Expected {
        let (size, sha256) = crate::feeds::sha256_file(p, &Gate::open()).unwrap();
        Expected { size, sha256 }
    }

    #[test]
    fn verified_load_matches_unverified_and_refuses_any_mismatch() {
        let d = Dir::new("verify");
        let sources = fixture(&d);
        let expect: Vec<Option<Expected>> = sources.iter().map(|s| Some(digest(&s.path))).collect();
        let plain = load_sources(&sources, Vec::new(), &BTreeSet::new()).unwrap();
        let verified = load_sources_verified(&sources, &expect, Vec::new(), &BTreeSet::new(), &Gate::open()).unwrap();
        assert_eq!(plain.meta.iter().map(|m| m.rule_id).collect::<Vec<_>>(), verified.meta.iter().map(|m| m.rule_id).collect::<Vec<_>>());
        assert_eq!(
            plain.coverage.sources.iter().map(cov_json).collect::<Vec<_>>(),
            verified.coverage.sources.iter().map(cov_json).collect::<Vec<_>>()
        );
        // Each source in turn (exclusion list, line formats, deferred, empty): a wrong
        // digest or size refuses the whole load, naming that source.
        for i in 0..sources.len() {
            let mut bad = expect.clone();
            if let Some(e) = bad[i].as_mut() {
                e.sha256 = "0".repeat(64);
            }
            match load_sources_verified(&sources, &bad, Vec::new(), &BTreeSet::new(), &Gate::open()) {
                Err(VerifiedLoadError::Mismatch(j)) => assert_eq!(j, i, "{}", sources[i].path.display()),
                other => panic!("{}: expected a mismatch, got {:?}", sources[i].path.display(), other.map(|_| ())),
            }
            let mut bad = expect.clone();
            if let Some(e) = bad[i].as_mut() {
                e.size += 1;
            }
            assert!(
                matches!(load_sources_verified(&sources, &bad, Vec::new(), &BTreeSet::new(), &Gate::open()), Err(VerifiedLoadError::Mismatch(j)) if j == i)
            );
        }
    }

    /// YARA sources are consumed whole by the compiler: verified before compilation.
    #[cfg(feature = "yara-engine")]
    #[test]
    fn verified_yara_source_is_checked_before_compilation() {
        let d = Dir::new("yara");
        d.w("r.yar", b"rule One { strings: $a = \"YARA-MARKER\" condition: $a }\n");
        d.w("s.ndb", format!("Body.One:0:*:{}\n", hex(b"MARKER-ONE")).as_bytes());
        let (sources, _) = dir_sources(&d.0, "local").unwrap();
        let expect: Vec<Option<Expected>> = sources.iter().map(|s| Some(digest(&s.path))).collect();
        let rs = load_sources_verified(&sources, &expect, Vec::new(), &BTreeSet::new(), &Gate::open()).unwrap();
        assert_eq!(rs.coverage.totals.yara_rules, 1);
        let y = sources.iter().position(|s| s.format == Format::Yara).unwrap();
        let mut bad = expect.clone();
        if let Some(e) = bad[y].as_mut() {
            e.sha256 = "f".repeat(64);
        }
        assert!(
            matches!(load_sources_verified(&sources, &bad, Vec::new(), &BTreeSet::new(), &Gate::open()), Err(VerifiedLoadError::Mismatch(j)) if j == y)
        );
        // A verified YARA source that is missing is an error, never an "invalid" record.
        std::fs::remove_file(&sources[y].path).unwrap();
        assert!(matches!(
            load_sources_verified(&sources, &expect, Vec::new(), &BTreeSet::new(), &Gate::open()),
            Err(VerifiedLoadError::Load(_))
        ));
    }

    #[test]
    fn stream_lines_equal_whole_file_lines() {
        let d = Dir::new("lines");
        for (n, case) in [&b""[..], b"\n", b"\n\n", b"a", b"a\n", b"a\r\nb", b"a\n\nb\n", b"\r\n\r", b"x\ry\n z \n"].iter().enumerate() {
            let name = format!("c{n}.mdb");
            d.w(&name, case);
            let src = Source { provider: "local".into(), path: d.0.join(&name), format: Format::Deferred("mdb") };
            let gate = Gate::open();
            let mut o = Opened::open(&src, false, &gate).unwrap();
            let mut got = Vec::new();
            o.for_each_line(&mut |i, l| got.push((i, content(l).to_vec()))).unwrap();
            let want: Vec<(usize, Vec<u8>)> = lines(case).map(|(i, l)| (i, l.to_vec())).collect();
            assert_eq!(got, want, "case {case:?}");
        }
    }
}
