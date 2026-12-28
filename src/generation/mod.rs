// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Immutable signature generations: verified compile, manifest, atomic activation and load re-verification
// Implements: ADR-042, AC-03, SEC-004, SEC-012, R38
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — generation lifecycle implementation and fault-injection tests
// Assisted-by: Claude Code (Anthropic) — bounded metadata check and passive compile-lock state
// Assisted-by: Claude Code (Anthropic) — managed-directory mode changes and same-descriptor source verification
// =============================================================================
//! Immutable signature generations (HLD §4.3, AC-03, SEC-004/012).
//!
//! `signatures/{staging/<id>/, generations/<id>/, current -> generations/<id>}`
//!
//! compile: lock → copy each eligible provider's latest handoff snapshot into the
//! compiler's own staging directory, each file opened once and hashed in the pass
//! that copies it, and verify that digest against the snapshot's digest manifest
//! (the updater cannot alter what is parsed) → parse/compile from the copy, each
//! source verified against its recorded digest in the same read that parses it
//! (no file is verified by name and then reopened) → refuse if accounting does not reconcile or
//! nothing is active → write manifest → fsync → rename into `generations/`
//! → (optionally) activate by atomically replacing the `current` symlink.
//!
//! A crash at any point leaves `current` on the previous good generation.
//! Stale staging directories are removed by the next compile.
//!
//! Integrity at use:
//! * `verify` (activation, rollback, `signatures verify`, `report health --full-verify`)
//!   hashes every source in the manifest, executable or not.
//! * `check_metadata` (default `report health` and `doctor`) is bounded: manifest plus one
//!   `lstat` per source (presence, type, recorded size); no source body is read.
//! * `load` (every scan) reads only the sources an ordinary scan needs, as classified
//!   at compile time in the manifest (`scan_load`), and verifies each of them against
//!   its manifest digest in the same streamed read that parses it; the rule set is
//!   used only if every digest matches (corruption ⇒ refusal, never a silent
//!   fallback). Sources the engine cannot execute (deferred formats, containers) are
//!   not opened; their accounting is the compile-time coverage in the manifest. A
//!   manifest without a classification this binary knows is loaded in full.
//! * A compile that would leave a provider without rules, which had some, does not replace the active
//!   generation ([`Lost`]); files that caused it are not taken again.
//! * Sources of a provider that may not be used now are never opened, and a generation that has
//!   some is not activated ([`eligibility`]).

pub mod eligibility;
pub mod included;
pub mod retention;
pub mod update;

use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use self::eligibility::{Clock, Eligibility, Evaluator, NotUsed};
use self::included::{GenRuleSet, Included, Keep};
use crate::feeds::{self, LOCAL, Registry, sha256_file};
use crate::governor::heavy::Gate;
use crate::model::FindingClass;
use crate::platform::failure::fault_point;
use crate::platform::paths::Paths;
use crate::signatures::{
    CoverageReport, Expected, Format, LoadTimings, RuleSet, Source, SourceCoverage, VerifiedLoadError, display_name, load_sources_verified,
};

pub const GEN_SCHEMA: &str = "imvscan-generation-1";

/// Version of the compile-time scan-load classification (`GenManifest::scan_load`).
/// A manifest without it, or with another version, is loaded in full. Bump it when a format
/// becomes executable: an older classification then names sources that a scan needs.
/// 2: logical signatures (`ldb`) are executable.
pub const SCAN_LOAD_VERSION: u32 = 2;

/// Which sources an ordinary scan reads, classified when the generation is compiled.
/// Additive and optional: binaries that do not know it ignore it and load in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanLoad {
    pub version: u32,
    /// Manifest paths of the sources whose formats the engine cannot execute (deferred
    /// formats, containers). A scan neither reads nor parses them. Their digests stay in
    /// `sources` (full verification) and their accounting in `coverage`.
    #[serde(default)]
    pub not_executable: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenSource {
    /// Empty in a manifest that does not record it: such a source is not used.
    #[serde(default)]
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// Path relative to the generation directory.
    pub path: String,
    pub format: String,
    pub size: u64,
    pub sha256: String,
}

/// A file of a provider when the generation was compiled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenDatabase {
    pub provider: String,
    pub file: String,
    /// False: left out by the selection, so it is not in `sources`.
    pub selected: bool,
    /// Values of the provider definition ([`feeds::databases`]). Absent: it does not name the file;
    /// such a file counts as malware and applies to any content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies_to: Option<String>,
}

/// A word in the names of the rules of `provider` that are not for malware ([`feeds::databases::RuleName`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenRuleName {
    pub provider: String,
    pub part: String,
    pub category: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Excluded {
    pub provider: String,
    pub reasons: Vec<String>,
}

/// A provider that has active rules in the active generation and would have none in a new one, although
/// it may be used. A damaged file must not replace working rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lost {
    pub provider: String,
    pub rules_before: u64,
    pub rules_after: u64,
    /// The new snapshot with these files; null: there are none, or they are the same as before.
    pub snapshot: Option<String>,
}

impl Lost {
    pub fn text(&self) -> String {
        let what = match &self.snapshot {
            Some(s) => format!("the files of snapshot {s} have none"),
            None => "a new generation would have none".into(),
        };
        format!("{}: {} active rules before, {} after ({what})", self.provider, self.rules_before, self.rules_after)
    }
}

/// What the administrator is told about it.
pub fn lost_text(l: &[Lost]) -> String {
    let list = l.iter().map(Lost::text).collect::<Vec<_>>().join("; ");
    format!("the rules in use stay in use, because a provider would have no active rules any more: {list}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenManifest {
    pub schema: String,
    pub id: String,
    pub created_at: String,
    pub engine_version: String,
    pub yara_mode: String,
    pub sources: Vec<GenSource>,
    pub excluded_providers: Vec<Excluded>,
    /// Providers whose exclusion lists apply to all providers (administrator policy, ADR-041).
    #[serde(default)]
    pub global_exclusion_providers: Vec<String>,
    /// The imported files of providers with their class, also those that were not selected. Not part of
    /// `sources`, because older versions refuse a field there that they do not know.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<GenDatabase>,
    /// Absent: every rule has the class of its file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_names: Vec<GenRuleName>,
    pub coverage: serde_json::Value,
    pub compile_duration_ms: u64,
    pub load_timings: serde_json::Value,
    pub compiled_size_bytes: u64,
    /// Peak RSS of the compiling process after loading this generation (upper bound of
    /// the scanner's rule memory; used for the memory-budget check at activation, R38).
    #[serde(default)]
    pub load_peak_rss_bytes: u64,
    /// Scan-time load classification (absent in older generations: full load).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_load: Option<ScanLoad>,
    /// The set of the included rules. Absent: none are in it, or an older version compiled it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_set: Option<GenRuleSet>,
}

impl GenManifest {
    /// Active and suppressed rules of `provider`.
    pub fn rules_of(&self, provider: &str) -> (u64, u64) {
        let g = &self.coverage["by_provider"][provider];
        (g["rules_active"].as_u64().unwrap_or(0), g["rules_suppressed"].as_u64().unwrap_or(0))
    }

    pub fn snapshot_of(&self, provider: &str) -> Option<&str> {
        self.sources.iter().find(|s| s.provider == provider)?.snapshot.as_deref()
    }

    /// When `provider` made the newest of its files in here ([`feeds::data_date`]).
    pub fn data_date(&self, paths: &Paths, provider: &str) -> Option<String> {
        let files = self.sources.iter().filter(|s| s.provider == provider);
        let files = files.map(|s| (s.path.rsplit('/').next().unwrap_or_default(), s.sha256.as_str()));
        feeds::data_date(paths, provider, self.snapshot_of(provider)?, files)
    }

    /// This program version compiled the generation: its rule counts are those of a scan.
    pub fn by_this_program(&self) -> bool {
        self.engine_version == env!("CARGO_PKG_VERSION")
    }

    /// What is recorded about the file `path` of [`GenSource`].
    pub fn database(&self, provider: &str, path: &str) -> Option<&GenDatabase> {
        let file = path.rsplit('/').next()?;
        self.databases.iter().find(|d| d.provider == provider && d.file == file)
    }

    /// What a match of a rule of `s` means, and whether it counts only in mail. A rule for malware
    /// counts everywhere, whatever the definition says.
    pub fn class_of(&self, s: &GenSource) -> (FindingClass, bool) {
        let d = self.database(&s.provider, &s.path);
        let class = FindingClass::of_category(d.and_then(|d| d.category.as_deref()));
        let mail = class == FindingClass::Spam || d.is_some_and(|d| d.applies_to.as_deref() == Some("mail"));
        (class, mail && !class.is_malware())
    }

    /// Executable rules counted at compile time.
    pub fn rules_active(&self) -> u64 {
        let by = self.coverage.get("by_provider").and_then(|v| v.as_object());
        by.map_or(0, |m| m.values().filter_map(|g| g.get("rules_active")?.as_u64()).fold(0, u64::saturating_add))
    }
}

/// Version of the scanner's per-file result semantics. Bump it in the same change as
/// anything that can alter which findings a file produces for unchanged rules and bytes
/// (matcher, parsers, reader limits, YARA-X upgrade). Every cached result is then
/// re-evaluated by the new binary (ADR-051: engine changes are handled conservatively).
/// 2: containers recognised as NOT_UNPACKED. 3: rule files of the installation recognised by
/// their content. 4: packages (deb, rpm), ar and cpio archives and ELF files with compressed
/// sections recognised as NOT_UNPACKED. 5: body rules written for normalised text or HTML run,
/// on those views of the file; a result stored before was made without them. The views depend on the
/// text itself (a script always has one), not on a container magic in the file. 6: logical
/// signatures (`ldb`) run; a result stored before was made without them. 7: the EICAR test file is recognised.
/// 8: a finding has a class; a result stored before does not have it. 9: a result is stored only for a file at rest on a disk; the
/// content of a file with a result stored before can have changed without a new time. 10: PDF files, OLE2 files (Office files
/// before 2007 and others) and the fonts woff and woff2 are recognised as NOT_UNPACKED; a result stored before says COMPLETE.
pub const RESULT_SEMANTICS: u32 = 10;

/// Identity of the RUNNING engine for cache eligibility: package version plus
/// `RESULT_SEMANTICS`. Deliberately not the generation's `engine_version`, which names
/// the binary that compiled the generation: a newer binary scanning with an older
/// generation must not reuse results the older binary produced (P3 finding, DELTA_AND_PRECOMPILED.md).
pub fn engine_identity() -> String {
    format!("{}+rs{}", env!("CARGO_PKG_VERSION"), RESULT_SEMANTICS)
}

/// Incremental-cache component fingerprints of a generation (see `engine::cache`).
/// Each covers the rule sources of its engine class plus everything that can change
/// that class's results: exclusion lists, exclusion policy, compiling and running
/// engine identity, body limit. A finding names its rule file and has the class of it, so both are part of
/// it too: after a change the files are scanned again.
pub fn fingerprints(m: &GenManifest, max_body: usize) -> crate::engine::cache::Fingerprints {
    fingerprints_for(m, max_body, &engine_identity())
}

/// `fingerprints` for an explicit running-engine identity (testable).
pub fn fingerprints_for(m: &GenManifest, max_body: usize, running: &str) -> crate::engine::cache::Fingerprints {
    use sha2::{Digest, Sha256};
    let mut common: Vec<String> = m
        .sources
        .iter()
        .filter(|s| matches!(s.format.as_str(), "ign" | "ign2"))
        .map(|s| format!("{}:{}:{}", s.provider, s.format, s.sha256))
        .collect();
    common.sort();
    common.push(format!("global={}", m.global_exclusion_providers.join(",")));
    common.push(format!("engine={}", m.engine_version));
    common.push(format!("running={running}"));
    let fp = |class: &[&str], extra: &str| {
        let mut v: Vec<String> = m
            .sources
            .iter()
            .filter(|s| class.contains(&s.format.as_str()))
            .map(|s| {
                let (class, mail) = m.class_of(s);
                let names = m.rule_names.iter().filter(|n| n.provider == s.provider);
                let names: String = names.map(|n| format!(":{}={}", n.part, n.category)).collect();
                format!("{}:{}:{}:{}:{}:{mail}{names}", s.provider, s.format, s.sha256, s.path, class.name())
            })
            .collect();
        v.sort();
        let mut h = Sha256::new();
        for s in v.iter().chain(common.iter()) {
            h.update(s.as_bytes());
            h.update(b"\n");
        }
        h.update(extra.as_bytes());
        h.finalize().iter().take(16).map(|b| format!("{b:02x}")).collect::<String>()
    };
    crate::engine::cache::Fingerprints {
        hash: fp(&["hdb", "hsb", "lmd_md5", "lmd_sha256"], ""),
        body: fp(&["ndb", "ldb", "lmd_hex"], &format!("max_body={max_body}")),
        yara: fp(&["yara"], &format!("max_body={max_body};yara={}", m.yara_mode)),
    }
}

#[derive(Debug)]
pub struct GenError(pub String);
impl GenError {
    /// Another process compiles or activates rules at this moment.
    pub fn is_busy(&self) -> bool {
        self.0 == LOCK_BUSY
    }
    /// The files were read and are not those of the manifest.
    pub fn is_corrupt(&self) -> bool {
        self.0.starts_with("generation ") && self.0.contains(" is corrupt: ")
    }
}
impl std::fmt::Display for GenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
fn gerr<T>(s: impl Into<String>) -> Result<T, GenError> {
    Err(GenError(s.into()))
}
fn io<E: std::fmt::Display>(ctx: &Path) -> impl FnOnce(E) -> GenError + '_ {
    move |e| GenError(format!("{}: {e}", ctx.display()))
}

/// Create an application directory and its missing parents: never through a symlink,
/// checked against the trust rules ([`crate::platform::ensure_dir`]).
fn ensure_dir(d: &Path) -> Result<(), GenError> {
    app_dir(d).map(drop)
}

/// [`ensure_dir`], keeping the managed directory for descriptor-relative mode changes.
fn app_dir(d: &Path) -> Result<crate::platform::AppDir, GenError> {
    crate::platform::ensure_app_dir(d, crate::platform::DIR_MODE, &crate::platform::paths::TrustPolicy::for_process())
        .map_err(|e| GenError(e.to_string()))
}

fn gens_dir(p: &Paths) -> PathBuf {
    p.signatures.join("generations")
}
fn staging_dir(p: &Paths) -> PathBuf {
    p.signatures.join("staging")
}
fn current_link(p: &Paths) -> PathBuf {
    p.signatures.join("current")
}

fn valid_gen_id(s: &str) -> bool {
    s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit())
}

fn fsync_dir(p: &Path) -> Result<(), GenError> {
    crate::platform::sync_dir(p).map_err(io(p))
}

const LOCK_BUSY: &str = "another signature compile/activation is in progress";

/// Exclusive, non-blocking compile lock (released when the file is dropped).
fn lock(paths: &Paths) -> Result<std::fs::File, GenError> {
    ensure_dir(&paths.locks)?;
    let lp = paths.locks.join("signatures.lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o640)
        .custom_flags(crate::platform::NOFOLLOW_FLAG)
        .open(&lp)
        .map_err(io(&lp))?;
    rustix::fs::flock(f.as_fd(), rustix::fs::FlockOperation::NonBlockingLockExclusive).map_err(|_| GenError(LOCK_BUSY.into()))?;
    Ok(f)
}

pub fn list(paths: &Paths) -> Result<Vec<String>, GenError> {
    let d = gens_dir(paths);
    let rd = match std::fs::read_dir(&d) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return gerr(format!("{}: {e}", d.display())),
    };
    let mut v: Vec<String> =
        rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| valid_gen_id(n)).collect();
    v.sort();
    Ok(v)
}

pub fn current(paths: &Paths) -> Result<Option<String>, GenError> {
    let l = current_link(paths);
    match std::fs::read_link(&l) {
        Ok(t) => {
            let id = t.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if !valid_gen_id(&id) || t != Path::new("generations").join(&id) {
                return gerr(format!("{}: unexpected link target {}", l.display(), t.display()));
            }
            Ok(Some(id))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => gerr(format!("{}: {e}", l.display())),
    }
}

/// Read a generation's manifest and check its schema, id and source paths (no hashing).
fn read_checked(paths: &Paths, id: &str) -> Result<(PathBuf, GenManifest), GenError> {
    if !valid_gen_id(id) {
        return gerr(format!("invalid generation id '{id}'"));
    }
    let dir = gens_dir(paths).join(id);
    let mp = dir.join("manifest.json");
    let m = parse_manifest(&mp)?;
    if m.schema != GEN_SCHEMA || m.id != id {
        return gerr(format!("{}: schema/id mismatch", mp.display()));
    }
    for s in &m.sources {
        if s.path.contains("..") || s.path.starts_with('/') {
            return gerr(format!("{}: unsafe source path {}", mp.display(), s.path));
        }
    }
    Ok((dir, m))
}

fn corrupt(id: &str, path: &str) -> GenError {
    GenError(format!("generation {id} is corrupt: {path} does not match its manifest digest"))
}

/// Read and fully verify a generation (manifest + every source digest, executable or not).
pub fn verify(paths: &Paths, id: &str, gate: &Gate) -> Result<(PathBuf, GenManifest), GenError> {
    let (dir, m) = read_checked(paths, id)?;
    for s in &m.sources {
        let p = dir.join(&s.path);
        // Test hook: a command that must not read source bodies fails here if it does.
        fault_point("generation_verify_read");
        let (size, sha) = sha256_file(&p, gate).map_err(io(&p))?;
        if size != s.size || sha != s.sha256 {
            return Err(corrupt(id, &s.path));
        }
    }
    Ok((dir, m))
}

/// Result of the bounded metadata check of a generation ([`check_metadata`]).
#[derive(Debug, Clone, Serialize)]
pub struct MetadataCheck {
    pub id: String,
    pub sources: usize,
    /// Sum of the source sizes recorded in the manifest (bytes NOT read by this check).
    pub source_bytes: u64,
    /// Findings that do not prove corruption but call for a full verification.
    pub warnings: Vec<String>,
}

/// Bounded integrity check of a generation from metadata only: the manifest is read and
/// checked (schema, id, safe source paths, a recorded SHA-256 for every source), and every
/// source is examined through a path-only descriptor: present, a regular file (not a symlink), the size recorded in the
/// manifest. No source body is opened or read, so its cost does not grow with the size of
/// the rule set. A source modified after the manifest was written, or writable by group or
/// others, is a warning (the generation is immutable and read-only by construction).
/// Corruption that keeps size and mtime is only found by [`verify`].
pub fn check_metadata(paths: &Paths, id: &str) -> Result<MetadataCheck, GenError> {
    use rustix::fs::FileType;
    let (dir, m) = read_checked(paths, id)?;
    let mp = dir.join("manifest.json");
    let (_, mm) = crate::platform::open_path_nofollow(&mp).map_err(io(&mp))?;
    let manifest_mtime = (mm.st_mtime, mm.st_mtime_nsec);
    let mut out = MetadataCheck { id: id.to_string(), sources: m.sources.len(), source_bytes: 0, warnings: Vec::new() };
    for s in &m.sources {
        if s.sha256.len() != 64 || !s.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return gerr(format!("generation {id}: manifest records no valid SHA-256 for {}", s.path));
        }
        let p = dir.join(&s.path);
        let (_, md) =
            crate::platform::open_path_nofollow(&p).map_err(|e| GenError(format!("generation {id} is incomplete: {}: {e}", s.path)))?;
        if FileType::from_raw_mode(md.st_mode) != FileType::RegularFile {
            return gerr(format!("generation {id} is corrupt: {} is not a regular file", s.path));
        }
        let size = u64::try_from(md.st_size).unwrap_or(0);
        if size != s.size {
            return gerr(format!("generation {id} is corrupt: {} has size {}, its manifest records {}", s.path, size, s.size));
        }
        if (md.st_mtime, md.st_mtime_nsec) > manifest_mtime {
            out.warnings.push(format!("{} was modified after the manifest was written", s.path));
        }
        if md.st_mode & 0o022 != 0 {
            out.warnings.push(format!("{} is writable by group or others (mode {:04o})", s.path, md.st_mode & 0o7777));
        }
        out.source_bytes += s.size;
    }
    Ok(out)
}

/// Whether a signature compile or activation holds `locks/signatures.lock` now ([`crate::platform::lock_held`]).
pub fn compile_lock_held(paths: &Paths) -> std::io::Result<bool> {
    crate::platform::lock_held(&paths.locks.join("signatures.lock"))
}

/// Sources a scan does not read, from the manifest's `scan_load` classification:
/// `Ok(None)` = load every source (no classification, or a version this binary does
/// not know). A classification that names a source that is not in the manifest, or
/// one whose format the engine can execute, is refused: a scan never skips a source
/// the manifest's own format says is needed.
fn scan_skips(m: &GenManifest) -> Result<Option<Vec<bool>>, GenError> {
    let Some(sl) = m.scan_load.as_ref().filter(|sl| sl.version == SCAN_LOAD_VERSION) else { return Ok(None) };
    let mut skip = vec![false; m.sources.len()];
    for p in &sl.not_executable {
        let inconsistent = || GenError(format!("generation {}: scan-load classification of {p} is inconsistent with its manifest", m.id));
        let i = m.sources.iter().position(|s| &s.path == p).ok_or_else(inconsistent)?;
        match Format::detect(Path::new(p)) {
            Some(f) if !f.needed_at_scan() && f.name() == m.sources[i].format => skip[i] = true,
            _ => return Err(inconsistent()),
        }
    }
    Ok(Some(skip))
}

/// Compile-time accounting of every source, as recorded in the manifest.
fn recorded_coverage(m: &GenManifest) -> Option<Vec<SourceCoverage>> {
    serde_json::from_value(m.coverage.get("sources")?.clone()).ok()
}

/// Whether `c` can be the accounting of a source that a scan skips: no active rule, every line accounted
/// for, and no number that could overflow a sum. Otherwise the source is loaded and counted again: numbers
/// of a damaged manifest must never look like rules that ran.
fn plausible_without_rules(c: &SourceCoverage) -> bool {
    const MOST: u64 = 1 << 40;
    let mut parts =
        [c.non_rule_lines, c.suppressed, c.exclusion_entries].into_iter().chain(c.unsupported.values().chain(c.invalid.values()).copied());
    (c.native_supported, c.duplicate_aliases) == (0, 0)
        && c.physical_lines.max(c.original_bytes).max(c.parse_ms) <= MOST
        && parts.try_fold(0u64, u64::checked_add) == Some(c.physical_lines)
}

fn coverage_key(provider: &str, source: &str, format: &str) -> (String, String, String) {
    (provider.to_string(), source.to_string(), format.to_string())
}

/// Complete a scan-time coverage report with the recorded accounting of the sources the
/// scan did not read, in the manifest's order (the order of a full load).
fn merge_recorded(cov: &mut CoverageReport, recorded: Vec<SourceCoverage>, skipped: &[(String, String, String)]) {
    let mut fresh = std::mem::take(&mut cov.sources);
    let mut out = Vec::with_capacity(recorded.len());
    for r in recorded {
        let key = coverage_key(&r.provider, &r.source, &r.format);
        if skipped.contains(&key) {
            out.push(r);
        } else if let Some(pos) = fresh.iter().position(|f| coverage_key(&f.provider, &f.source, &f.format) == key) {
            out.push(fresh.remove(pos));
        }
    }
    out.append(&mut fresh);
    cov.sources = out;
    cov.recompute();
}

/// A generation as a scan uses it.
pub struct Loaded {
    pub rules: RuleSet,
    /// Only with the sources that may be used now: what is derived from it (cache fingerprints,
    /// provenance) is about the rules of this scan.
    pub manifest: GenManifest,
    pub eligibility: Eligibility,
}

/// Load a generation (`pin` or the current one) into memory for scanning.
///
/// Sources of providers that may not be used now stay closed ([`eligibility`]).
///
/// Reads and parses only the sources a scan needs (see `scan_skips`), each verified
/// against its manifest digest in the same streamed read that parses it; any mismatch
/// refuses the whole generation. Sources not read keep their compile-time accounting.
pub fn load(paths: &Paths, pin: Option<&str>) -> Result<Loaded, GenError> {
    let id = match pin {
        Some(p) => p.to_string(),
        None => current(paths)?.ok_or_else(|| GenError(NONE_ACTIVE.into()))?,
    };
    // Held until everything is read.
    let _in_use = retention::in_use(&gens_dir(paths).join(&id))?;
    let (dir, mut m) = read_checked(paths, &id)?;
    let mut skip = scan_skips(&m)?.unwrap_or_else(|| vec![false; m.sources.len()]);
    let eligibility = eligibility::check(paths, &m);
    if eligibility.not_used.iter().any(|n| n.in_generation) {
        let allowed: Vec<bool> = m.sources.iter().map(|s| eligibility.allows(&s.provider)).collect();
        let (mut a, mut b) = (allowed.iter(), allowed.iter());
        m.sources.retain(|_| a.next() == Some(&true));
        skip.retain(|_| b.next() == Some(&true));
        m.global_exclusion_providers.retain(|p| eligibility.allows(p));
        if let Some(sl) = &mut m.scan_load {
            sl.not_executable.retain(|p| m.sources.iter().any(|s| s.path == *p));
        }
    }
    let skipped: Vec<(String, String, String)> = m
        .sources
        .iter()
        .zip(&skip)
        .filter(|(_, k)| **k)
        .map(|(s, _)| coverage_key(&s.provider, &display_name(Path::new(&s.path)), &s.format))
        .collect();
    // The accounting of a skipped source comes from the manifest; without it, load in full.
    let recorded = if skipped.is_empty() {
        None
    } else {
        let of = |k: &(String, String, String), c: &SourceCoverage| coverage_key(&c.provider, &c.source, &c.format) == *k;
        recorded_coverage(&m)
            .filter(|r| skipped.iter().all(|k| r.iter().any(|c| of(k, c)) && r.iter().filter(|c| of(k, c)).all(plausible_without_rules)))
    };
    if recorded.is_none() {
        skip.fill(false);
    }
    let mut sources = Vec::new();
    let mut expect = Vec::new();
    let mut rel = Vec::new();
    for (s, _) in m.sources.iter().zip(&skip).filter(|(_, k)| !**k) {
        let path = dir.join(&s.path);
        let format = Format::detect(&path).ok_or_else(|| GenError(format!("{}: unknown format", s.path)))?;
        sources.push(Source { provider: s.provider.clone(), path, format });
        expect.push(Some(Expected { size: s.size, sha256: s.sha256.clone() }));
        rel.push(s.path.as_str());
    }
    let global: std::collections::BTreeSet<String> = m.global_exclusion_providers.iter().cloned().collect();
    let mut rs = load_sources_verified(&sources, &expect, Vec::new(), &global, &Gate::open()).map_err(|e| match e {
        VerifiedLoadError::Mismatch(i) => corrupt(&id, rel.get(i).copied().unwrap_or("a source")),
        VerifiedLoadError::Load(e) => GenError(e.0),
    })?;
    if let Some(recorded) = recorded {
        merge_recorded(&mut rs.coverage, recorded, &skipped);
    }
    rs.own_files = own_rule_files(paths);
    rs.other_sources = m
        .sources
        .iter()
        .filter_map(|s| {
            let (class, mail_only) = m.class_of(s);
            let source = display_name(Path::new(&s.path));
            (!class.is_malware()).then(|| crate::signatures::OtherSource { provider: s.provider.clone(), source, class, mail_only })
        })
        .collect();
    let name = |n: &GenRuleName| crate::signatures::OtherName {
        provider: n.provider.clone(),
        name: feeds::databases::RuleName { part: n.part.clone(), category: n.category.clone() },
    };
    rs.other_names = m.rule_names.iter().map(name).collect();
    Ok(Loaded { rules: rs, manifest: m, eligibility })
}

/// Digests of the YARA source files of this installation: every generation kept here, the
/// rules of the package and those of signed sets that pass their check. YARA only: its files carry the searched text itself. A manifest that
/// cannot be read contributes nothing, so its files are scanned and reported as any other file.
fn own_rule_files(paths: &Paths) -> std::collections::BTreeSet<String> {
    let active = current(paths).ok().flatten();
    let (mut out, mut in_use) = (std::collections::BTreeSet::new(), None);
    for id in list(paths).unwrap_or_default() {
        let Ok(m) = read_manifest(paths, &id) else { continue };
        if active.as_ref() == Some(&id) {
            in_use = included::active_version(&m);
        }
        out.extend(m.sources.into_iter().filter(|s| s.provider != feeds::LOCAL && s.format == "yara").map(|s| s.sha256));
        out.extend(m.rule_set.into_iter().flat_map(|r| r.other_yara));
    }
    out.extend(crate::ruleset::yara_of_other_sets(paths, in_use));
    out.extend(feeds::bundled_files(paths).into_iter().filter(|f| f.format == "yara").map(|f| f.sha256));
    out
}

/// Copy `src` into the compiler's own staging file `dst` and return the size and digest of
/// the bytes copied. `src` is opened once (no symlink followed, regular file checked on
/// the descriptor) and hashed in the same pass that copies it, so the digest compared with
/// `expect` and recorded in the manifest is that of exactly what was staged: a file
/// replaced at `src` after the open is never read. On a mismatch the caller removes the
/// staging directory.
fn copy_verified(src: &Path, dst: &Path, expect: Option<(u64, &str)>, gate: &Gate) -> Result<(u64, String), GenError> {
    if let Some(parent) = dst.parent() {
        ensure_dir(parent)?;
    }
    let mut inp = crate::platform::open_regular(src, true).map_err(io(src))?;
    fault_point("compile_source_opened");
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(dst).map_err(io(dst))?;
    let (size, sha) = feeds::copy_hashed(&mut inp, &mut out, gate).map_err(io(src))?;
    out.sync_all().map_err(io(dst))?;
    if let Some((s0, h0)) = expect
        && (s0 != size || h0 != sha)
    {
        return gerr(format!("{}: does not match its recorded digest", src.display()));
    }
    Ok((size, sha))
}

/// Generations and staging are read-only (directories 0550, files 0440), changed on
/// descriptors without following any symlink, below the managed directory `base` and only
/// on what the compiler's own user created (anything else is refused and left unchanged).
fn make_readonly(base: &crate::platform::AppDir, name: &str) -> Result<(), GenError> {
    crate::platform::set_tree_mode(base, std::ffi::OsStr::new(name), 0o550, Some(0o440)).map_err(|e| GenError(e.to_string()))
}

/// Remove the tree `name` of the managed directory `base`. Generations/staging are made
/// read-only; write permission is restored first, under the same rules as [`make_readonly`].
/// A tree with an entry the compiler did not create is refused and left in place.
fn remove_tree(base: &crate::platform::AppDir, name: &std::ffi::OsStr) -> Result<(), GenError> {
    crate::platform::set_tree_mode(base, name, 0o750, None).map_err(|e| GenError(format!("refusing to remove it: {e}")))?;
    let _ = std::fs::remove_dir_all(base.path().join(name));
    Ok(())
}

/// What the rules of the eligible providers need before a scan.
enum Need {
    Nothing,
    /// A complete generation that an interrupted run published but did not activate.
    Activate(String),
    Compile,
}

/// Compares the snapshots of the eligible providers, and the program version that compiled it,
/// with the active generation: another version may execute other rules, so the recorded counts
/// would contradict a scan. Administrator rules (`rules.d`) are not compared: only an explicit
/// compile puts an edit there into effect. Nothing is needed
/// when no eligible provider has a snapshot, or when the administrator activated the current
/// generation (rollback, activate) and one with these snapshots exists.
fn need(paths: &Paths, reg: &Registry, now: &str, gate: &Gate) -> Result<Need, GenError> {
    let (want, included) = wanted(paths, reg, now)?;
    if want.snapshots.is_empty() {
        return Ok(Need::Nothing);
    }
    let has = |id: &str| -> Result<bool, GenError> {
        let m = read_manifest(paths, id)?;
        let snapshots = m.sources.into_iter().filter_map(|s| Some((s.provider, s.snapshot?))).collect();
        Ok(want == Wanted { rule_set: m.rule_set.map(|r| r.version), snapshots })
    };
    let ours = |id: &str| -> Result<bool, GenError> { Ok(read_manifest(paths, id)?.by_this_program()) };
    // The same compile was already tried and would have cost a provider its rules.
    if current(paths)?.is_some() && Withheld::read(paths).is_some_and(|w| w == Withheld::of(want.clone())) {
        return Ok(Need::Nothing);
    }
    // Their key is revoked now: no choice of the administrator keeps them.
    if included.revoked.is_some() {
        return Ok(Need::Compile);
    }
    let good = |id: &str| read_manifest(paths, id).is_ok_and(|m| !included.is_revoked(&m));
    let any = || -> Result<bool, GenError> { Ok(list(paths)?.iter().any(|id| has(id).unwrap_or(false))) };
    Ok(match current(paths)? {
        Some(cur) if has(&cur)? && ours(&cur)? => Need::Nothing,
        // The administrator's choice stands as long as all of it may be used.
        Some(cur) if chosen(paths).as_deref() == Some(cur.as_str()) && any()? && usable(paths, &cur)? => Need::Nothing,
        Some(_) => Need::Compile,
        None => match list(paths)?.into_iter().rev().find(|id| has(id).unwrap_or(false) && ours(id).unwrap_or(false) && good(id)) {
            Some(id) if verify(paths, &id, gate).is_ok() => Need::Activate(id),
            _ => Need::Compile,
        },
    })
}

/// What a compile on this program's own account would take now.
fn wanted(paths: &Paths, reg: &Registry, now: &str) -> Result<(Wanted, Included), GenError> {
    let clock = Clock::of(paths, reg, now);
    let included = Included::read(paths, reg, clock.date(), Keep::IfNewer)?;
    let mut want = Wanted::default();
    for st in reg.status(paths, clock.date()).iter().filter(|s| s.eligible) {
        if let Some((_, m)) = included.snapshot(paths, st).map_err(|e| GenError(e.0))?
            && m.files.iter().any(|f| st.selection.uses(&f.name))
        {
            if st.acquisition_method == feeds::BUNDLED {
                want.rule_set = included.version();
            }
            want.snapshots.insert((st.id.clone(), m.id));
        }
    }
    Ok((want, included))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Wanted {
    /// Version of the set of included rules, if any of them are wanted.
    #[serde(default)]
    rule_set: Option<String>,
    /// Provider and snapshot id.
    snapshots: std::collections::BTreeSet<(String, String)>,
}

/// A compile on this program's own account that was not taken because a provider would have lost
/// all its rules: not repeated until the program version or the data changes.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Withheld {
    program: String,
    #[serde(flatten)]
    wanted: Wanted,
}

impl Withheld {
    fn of(wanted: Wanted) -> Self {
        Withheld { program: env!("CARGO_PKG_VERSION").into(), wanted }
    }
    fn file(paths: &Paths) -> PathBuf {
        paths.signatures.join("withheld.json")
    }
    fn read(paths: &Paths) -> Option<Self> {
        serde_json::from_slice(&crate::platform::read_regular(&Self::file(paths), true, 1 << 20).ok()?).ok()
    }
}

/// Whether the next scan would make rules active by itself ([`first_use`]); nothing is changed. An error if
/// the compile would refuse a rule file, because it is not the recorded one.
pub fn first_scan_prepares(paths: &Paths, now: &str) -> Result<bool, GenError> {
    let reg = Registry::load(paths).map_err(|e| GenError(e.0))?;
    if matches!(need(paths, &reg, now, &Gate::open())?, Need::Nothing) {
        return Ok(false);
    }
    let today = &now[..10.min(now.len())];
    let included = Included::read(paths, &reg, today, Keep::IfNewer)?;
    for st in reg.status(paths, today).iter().filter(|s| s.eligible) {
        let Some((dir, m)) = included.snapshot(paths, st).map_err(|e| GenError(e.0))? else { continue };
        for f in &m.files {
            let p = dir.join(&f.name);
            let (size, sha256) = sha256_file(&p, &Gate::open()).map_err(|e| GenError(format!("{}: {e}", p.display())))?;
            if (size, sha256.as_str()) != (f.size, f.sha256.as_str()) {
                return gerr(format!("{}: does not match its recorded digest", p.display()));
            }
        }
    }
    Ok(true)
}

fn usable(paths: &Paths, id: &str) -> Result<bool, GenError> {
    Ok(eligibility::check(paths, &read_manifest(paths, id)?).of_generation().not_used.is_empty())
}

/// Generation that the administrator activated explicitly (activate, rollback), if any.
fn chosen(paths: &Paths) -> Option<String> {
    crate::platform::read_regular_text(&choice_file(paths), true, 4096).ok().map(|s| s.trim().to_string())
}
fn choice_file(paths: &Paths) -> PathBuf {
    paths.signatures.join("administrator-choice")
}

/// Result of [`provision`].
pub enum Provision {
    NotNeeded,
    Activated(String),
    Compiled(Box<CompileOutcome>),
    /// The active generation stays: these providers would have lost all their rules.
    Withheld(Vec<Lost>),
}

/// Before a compile: a revocation that came with a good set counts from now on.
fn remember_keys(paths: &Paths) -> Result<(), GenError> {
    crate::ruleset::Sets::read(paths).remember(paths).map_err(|e| GenError(e.to_string()))
}

/// How long [`provision`] waits for a compile or activation of another process.
const PROVISION_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Make the rules of the eligible providers the active generation, only if that is needed. Waits
/// for another compile and then looks again, so concurrent first scans all get the rules. The
/// administrator's own rules stay as they were last compiled.
pub fn provision(paths: &Paths, reg: &Registry, now: &str, memory_budget_mib: u64, gate: &Gate) -> Result<Provision, GenError> {
    remember_keys(paths)?;
    let t0 = Instant::now();
    loop {
        let r = match need(paths, reg, now, gate)? {
            Need::Nothing => return Ok(Provision::NotNeeded),
            Need::Activate(id) => {
                lock(paths).and_then(|_l| activate_locked(paths, &id, memory_budget_mib, gate)).map(|()| Provision::Activated(id))
            }
            Need::Compile => match compile_with(paths, reg, now, Purpose::OwnAccount, memory_budget_mib, gate) {
                // Without the refused files there is another set to try: the snapshots before them.
                Ok(o) if o.refused_files => continue,
                Ok(o) if !o.withheld.is_empty() => {
                    let w = Withheld::of(wanted(paths, reg, now)?.0);
                    let f = Withheld::file(paths);
                    crate::platform::write_atomic(&f, serde_json::to_string_pretty(&w).unwrap().as_bytes()).map_err(io(&f))?;
                    Ok(Provision::Withheld(o.withheld))
                }
                r => r.map(|o| Provision::Compiled(Box::new(o))),
            },
        };
        match r {
            Err(e) if e.is_busy() && t0.elapsed() < PROVISION_WAIT && !gate.must_end() => {
                std::thread::sleep(std::time::Duration::from_millis(200))
            }
            r => return r,
        }
    }
}

/// First use of this program version without a package script (portable archive, per-user state):
/// [`provision`], only when no generation is active, another program version compiled the active one, or
/// newer included rules seem to be installed, or the key of those in use is known as revoked. A damaged active generation stays an error of the scan.
pub fn first_use(paths: &Paths, now: &str, memory_budget_mib: u64, gate: &Gate) -> Result<Provision, GenError> {
    if !first_use_needed(paths)? {
        return Ok(Provision::NotNeeded);
    }
    let reg = Registry::load(paths).map_err(|e| GenError(e.0))?;
    provision(paths, &reg, now, memory_budget_mib, gate)
}

/// Whether [`first_use`] has something to do.
pub fn first_use_needed(paths: &Paths) -> Result<bool, GenError> {
    if let Some(cur) = current(paths)?
        && read_manifest(paths, &cur).map_or(true, |m| {
            m.by_this_program() && !crate::ruleset::offers_newer(paths, included::active_version(&m)) && !included::known_revoked(paths, &m)
        })
    {
        return Ok(false);
    }
    Ok(true)
}

/// Said by a command that needs the active generation.
pub const NONE_ACTIVE: &str = "No rules are prepared yet: the first scan does it. Or run: imvscan signatures compile";

pub struct CompileOutcome {
    pub manifest: GenManifest,
    pub activated: bool,
    pub coverage: CoverageReport,
    pub timings: LoadTimings,
    /// The administrator's rules were taken over from the active generation, and `rules.d` holds
    /// something else: edits that wait for an explicit compile.
    pub own_rules_not_compiled: bool,
    /// Imported files that are not used by default, where the administrator has not chosen files.
    pub left_out: Vec<String>,
    /// Not empty: not activated, because these providers would have lost all their rules.
    pub withheld: Vec<Lost>,
    /// Files were refused for it: the next compile takes the snapshots before them.
    pub refused_files: bool,
    /// Old copies of signatures that the activation made superfluous.
    pub removed: retention::Removed,
    /// What is different in the included rules compared with the generation that was active.
    pub changes: Vec<String>,
}

impl CompileOutcome {
    /// What the administrator should know besides the result.
    pub fn notices(&self) -> Vec<String> {
        let more = [self.left_out_text(), self.removed.text(), self.removed.problem_text()];
        self.changes.iter().cloned().chain(more.into_iter().flatten()).collect()
    }
    /// A notice about [`Self::left_out`].
    fn left_out_text(&self) -> Option<String> {
        let list = self.left_out.join(", ");
        (!list.is_empty())
            .then(|| format!("not used by default: {list}. To choose files, name them under [databases] in feeds.d/PROVIDER.toml"))
    }
    /// Whose rules were compiled, for a message: the providers and "own rules".
    pub fn whose(&self) -> String {
        let ids: std::collections::BTreeSet<&str> = self.manifest.sources.iter().map(|s| s.provider.as_str()).collect();
        let own = ids.contains(LOCAL).then_some("own rules");
        ids.iter().copied().filter(|p| *p != LOCAL).chain(own).collect::<Vec<_>>().join(", ")
    }
}

/// Where a compile takes the administrator's own rules from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnRules {
    /// `rules.d`: the administrator asked for this compile.
    RulesDir,
    /// The active generation, as last compiled: this program compiles on its own account and must
    /// not put an edit into effect that the administrator has not compiled. `rules.d` when no
    /// generation is active.
    Active,
}

/// One own rule file to stage: from `rules.d`, or from a generation with its recorded digest.
struct OwnRule {
    src: PathBuf,
    name: String,
    format: String,
    expect: Option<(u64, String)>,
}

/// What a compile leaves free, beside its own need, when rules are active already.
const COMPILE_SPARE: u64 = 256 << 20;

/// Refuses a compile that does not fit on the disk, before it writes. A generation is a copy of its sources; the need is
/// twice the larger of the new sources and the active generation.
fn enough_space(paths: &Paths, reg: &Registry, now: &str, candidate: Option<&Candidate<'_>>) -> Result<(), GenError> {
    let clock = Clock::of(paths, reg, now);
    let replaced = |id: &str| candidate.is_some_and(|c| c.provider == id);
    let snapshots = reg.status(paths, clock.date()).into_iter().filter(|st| st.eligible && !replaced(&st.id));
    let new: u64 = snapshots
        .filter_map(|st| feeds::effective_snapshot(paths, &st).ok().flatten())
        .flat_map(|(_, m)| m.files)
        .chain(candidate.into_iter().flat_map(|c| c.manifest.files.clone()))
        .map(|f| f.size)
        .sum::<u64>()
        + crate::platform::disk::size_of_files(&paths.rules_d);
    let active = current(paths).ok().flatten().and_then(|id| read_manifest(paths, &id).ok());
    let active: u64 = active.map_or(0, |m| m.sources.iter().map(|s| s.size).fold(0, u64::saturating_add));
    // What replaces rules leaves some space. The first rules of an installation do not: without them nothing can be scanned.
    let spare = if active > 0 { COMPILE_SPARE } else { 0 };
    match crate::platform::disk::too_small(&paths.signatures, new.max(active).saturating_mul(2).saturating_add(spare)) {
        Some(why) => gerr(format!("{why} for the new rules. The active rules stay as they are. Free some space and run it again")),
        None => Ok(()),
    }
}

/// Regular files of `rules.d` in a known format, non-recursive (symlinks are not followed).
fn rules_dir_files(paths: &Paths) -> std::io::Result<Vec<OwnRule>> {
    let files = crate::platform::regular_entries(&paths.rules_d)?;
    Ok(files
        .into_iter()
        .filter_map(|src| {
            let format = Format::detect(&src)?.name().into();
            let name = src.file_name()?.to_string_lossy().into_owned();
            Some(OwnRule { src, name, format, expect: None })
        })
        .collect())
}

/// The own rules of generation `id`.
fn compiled_own_rules(paths: &Paths, id: &str) -> Result<Vec<OwnRule>, GenError> {
    let dir = gens_dir(paths).join(id);
    let own = read_manifest(paths, id)?.sources.into_iter().filter(|s| s.provider == LOCAL);
    own.map(|s| {
        let name = s.path.strip_prefix(&format!("sources/{LOCAL}/")).filter(|n| !n.is_empty() && !n.contains('/'));
        let name = name.ok_or_else(|| GenError(format!("generation {id}: unexpected path {}", s.path)))?.to_string();
        Ok(OwnRule { src: dir.join(&s.path), name, format: s.format, expect: Some((s.size, s.sha256)) })
    })
    .collect()
}

/// Whether `rules.d` holds other rules than `compiled`. What cannot be read counts as other.
fn rules_dir_differs(paths: &Paths, compiled: &[OwnRule], gate: &Gate) -> bool {
    let now = match rules_dir_files(paths) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return true,
    };
    now.len() != compiled.len()
        || now.iter().any(|f| {
            let was = compiled.iter().find(|c| c.name == f.name).and_then(|c| c.expect.as_ref());
            was.is_none_or(|was| sha256_file(&f.src, gate).ok().as_ref() != Some(was))
        })
}

/// Compile the rules of the eligible providers and of `rules.d`, as the administrator asked.
pub fn compile(
    paths: &Paths,
    reg: &Registry,
    now: &str,
    activate_after: bool,
    memory_budget_mib: u64,
    gate: &Gate,
) -> Result<CompileOutcome, GenError> {
    remember_keys(paths)?;
    compile_with(paths, reg, now, if activate_after { Purpose::Activate } else { Purpose::Publish }, memory_budget_mib, gate)
}

/// Who asked for a compile, and for what.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// The administrator: a generation that is not activated.
    Publish,
    /// The administrator: the active generation.
    Activate,
    /// This program, for a package update or the first scan.
    OwnAccount,
}

fn compile_with(
    paths: &Paths,
    reg: &Registry,
    now: &str,
    purpose: Purpose,
    memory_budget_mib: u64,
    gate: &Gate,
) -> Result<CompileOutcome, GenError> {
    let _lock = lock(paths)?;
    let own = if purpose == Purpose::OwnAccount { OwnRules::Active } else { OwnRules::RulesDir };
    let keep = if purpose == Purpose::OwnAccount { Keep::IfNewer } else { Keep::IfRefused };
    let included = Included::read(paths, reg, Clock::of(paths, reg, now).date(), keep)?;
    let mut b = build(paths, reg, now, own, None, &included, gate)?;
    let before = current(paths)?.and_then(|id| read_manifest(paths, &id).ok());
    b.changes = before.as_ref().map(|m| included::changes(reg, m, &b.manifest, included.revoked.as_deref())).unwrap_or_default();
    let lost = before.map(|m| lost(paths, reg, now, &m, &b.manifest, &included)).unwrap_or_default();
    let withhold = purpose != Purpose::Publish && !lost.is_empty();
    let mut refused_files = false;
    if withhold {
        for l in &lost {
            refused_files |= refuse(paths, reg, l, now)?;
        }
    }
    if b.rules_active() == 0 {
        let why = lost.iter().map(|l| format!("; {}", l.text())).collect::<String>();
        if purpose == Purpose::OwnAccount && refused_files {
            return Ok(b.outcome(false, lost, true));
        }
        return gerr(format!("{NO_RULES}{why}"));
    }
    if withhold && purpose == Purpose::OwnAccount {
        return Ok(b.outcome(false, lost, refused_files));
    }
    // A source that could not be read to its end must not be missing in the rules without a word.
    if gate.refused() {
        return gerr("the compile had to end early; nothing was published");
    }
    let b = publish(paths, b)?;
    fault_point("compile_before_activate");
    if withhold || purpose == Purpose::Publish {
        return Ok(b.outcome(false, lost, refused_files));
    }
    activate_newest(paths, &b.manifest.id, memory_budget_mib, gate)?;
    let mut o = b.outcome(true, lost, false);
    o.removed = retention::apply(paths);
    Ok(o)
}

/// Activate the generation just compiled: the newest rules are active again, and an earlier choice of
/// the administrator has ended.
fn activate_newest(paths: &Paths, id: &str, memory_budget_mib: u64, gate: &Gate) -> Result<(), GenError> {
    activate_locked(paths, id, memory_budget_mib, gate)?;
    let _ = std::fs::remove_file(choice_file(paths));
    let _ = std::fs::remove_file(Withheld::file(paths));
    Ok(())
}

const NO_SNAPSHOT: &str = "no imported snapshot";
const NONE_SELECTED: &str = "none of its imported files is selected";
const NO_RULES: &str = "no executable rule in any source; generation not published";

/// Active rules of each file of `provider` that is still to be used, and those that an exclusion list
/// suppresses.
pub fn rules_by_file(m: &GenManifest, st: &feeds::ProviderStatus) -> std::collections::BTreeMap<String, (u64, u64)> {
    let all = m.coverage["sources"].as_array().into_iter().flatten().filter(|s| s["provider"] == st.id.as_str());
    let name = |s: &serde_json::Value| s["source"].as_str().unwrap_or_default().to_string();
    let n = |s: &serde_json::Value, k: &str| s[k].as_u64().unwrap_or(0);
    all.filter(|s| st.selection.uses(&name(s))).map(|s| (name(s), (n(s, "native_supported"), n(s, "suppressed")))).collect()
}

/// The providers that may be used and have active rules in `before`, but none in `after`. Rules that an
/// exclusion list suppresses are there: switching them off is a decision, not damage. The same holds for
/// files that are no longer selected, for included rules whose key is revoked, and for a source that the set withdraws.
fn lost(paths: &Paths, reg: &Registry, now: &str, before: &GenManifest, after: &GenManifest, included: &Included) -> Vec<Lost> {
    let clock = Clock::of(paths, reg, now);
    let one = |st: feeds::ProviderStatus| {
        let had: u64 = rules_by_file(before, &st).values().map(|n| n.0).fold(0, u64::saturating_add);
        let (active, suppressed) = after.rules_of(&st.id);
        (st.eligible && had > 0 && active + suppressed == 0).then(|| Lost {
            rules_before: had,
            rules_after: active,
            snapshot: after.snapshot_of(&st.id).filter(|s| before.snapshot_of(&st.id) != Some(s)).map(String::from),
            provider: st.id,
        })
    };
    let judged =
        |st: &feeds::ProviderStatus| st.acquisition_method != feeds::BUNDLED || included.revoked.is_none() && !included.withdrawn(&st.id);
    reg.status(paths, clock.date()).into_iter().filter(judged).filter_map(one).collect()
}

/// Do not take the files again that cost a provider its rules. False: there are no new files to refuse.
fn refuse(paths: &Paths, reg: &Registry, l: &Lost, now: &str) -> Result<bool, GenError> {
    let content = l.snapshot.as_ref().and_then(|id| feeds::snapshot_content(paths, &l.provider, id));
    // Files of the package are not an import of the administrator: the package replaces them.
    let (Some(content), Some(st)) = (content, reg.get(&l.provider, paths, Clock::of(paths, reg, now).date())) else {
        return Ok(false);
    };
    feeds::reject(paths, &st, &content, "no_active_rules", &l.text(), now).map_err(|e| GenError(e.0))?;
    Ok(true)
}

/// A compiled generation in the staging directory. Removed when dropped before [`publish`].
struct Built {
    manifest: GenManifest,
    rs: RuleSet,
    own_rules_not_compiled: bool,
    left_out: Vec<String>,
    changes: Vec<String>,
    stage: Option<(crate::platform::AppDir, PathBuf)>,
}

impl Drop for Built {
    fn drop(&mut self) {
        if let Some((staging, _)) = &self.stage {
            let _ = remove_tree(staging, std::ffi::OsStr::new(&self.manifest.id));
        }
    }
}

impl Built {
    fn rules_active(&self) -> u64 {
        self.rs.coverage.by_provider.values().map(|g| g.rules_active).sum()
    }
    fn outcome(self, activated: bool, withheld: Vec<Lost>, refused_files: bool) -> CompileOutcome {
        CompileOutcome {
            manifest: self.manifest.clone(),
            activated,
            coverage: self.rs.coverage.clone(),
            timings: self.rs.timings.clone(),
            own_rules_not_compiled: self.own_rules_not_compiled,
            left_out: self.left_out.clone(),
            withheld,
            refused_files,
            removed: retention::Removed::default(),
            changes: self.changes.clone(),
        }
    }
}

/// Make a compiled generation available under its id. It is not active.
fn publish(paths: &Paths, mut b: Built) -> Result<Built, GenError> {
    fault_point("compile_before_publish");
    let gens = app_dir(&gens_dir(paths))?;
    let dst = gens_dir(paths).join(&b.manifest.id);
    if let Some((_, stage)) = &b.stage {
        std::fs::rename(stage, &dst).map_err(io(&dst))?;
    }
    b.stage = None;
    fsync_dir(&gens_dir(paths))?;
    // Read-only only after publication: moving a directory to another parent needs
    // write permission on the directory itself. Integrity rests on the digests.
    make_readonly(&gens, &b.manifest.id)?;
    Ok(b)
}

/// Files of one provider that are not its newest snapshot (yet).
struct Candidate<'a> {
    provider: &'a str,
    dir: &'a Path,
    manifest: &'a feeds::SnapshotManifest,
}

/// Compile the snapshots of all eligible providers and the own rules in the staging directory. The
/// caller holds the lock.
fn build(
    paths: &Paths,
    reg: &Registry,
    now: &str,
    own_rules: OwnRules,
    candidate: Option<Candidate<'_>>,
    included: &Included,
    gate: &Gate,
) -> Result<Built, GenError> {
    let t0 = Instant::now();
    app_dir(&gens_dir(paths))?;
    enough_space(paths, reg, now, candidate.as_ref())?;
    let staging = app_dir(&staging_dir(paths))?;
    // Crash recovery: remove leftovers of interrupted compiles.
    if let Ok(rd) = std::fs::read_dir(staging.path()) {
        for e in rd.flatten() {
            remove_tree(&staging, &e.file_name())?;
        }
    }
    let next = list(paths)?.last().map(|s| s.parse::<u32>().unwrap() + 1).unwrap_or(1);
    let id = format!("{next:06}");
    let stage = staging_dir(paths).join(&id);
    std::fs::create_dir(&stage).map_err(io(&stage))?;
    let mut own_rules_not_compiled = false;
    let mut left_out = Vec::new();
    let result = (|| {
        let clock = Clock::of(paths, reg, now);
        let today = clock.date();
        let mut gen_sources: Vec<GenSource> = Vec::new();
        let mut excluded = Vec::new();
        let mut databases = Vec::new();
        let mut rule_names = Vec::new();
        let mut global = std::collections::BTreeSet::new();
        for (id, _) in reg.undefined.iter().filter(|x| *x.1) {
            excluded.push(Excluded { provider: id.clone(), reasons: reg.undefined_reasons(paths, id) });
        }
        for st in reg.status(paths, today) {
            let snap = match &candidate {
                Some(c) if c.provider == st.id => Some((c.dir.to_path_buf(), c.manifest.clone())),
                _ => included.snapshot(paths, &st).map_err(|e| GenError(e.0))?,
            };
            if !st.eligible {
                if snap.is_some() {
                    excluded.push(Excluded { provider: st.id.clone(), reasons: st.blocked_by.clone() });
                }
                continue;
            }
            let Some((sdir, sm)) = snap else {
                excluded.push(Excluded { provider: st.id.clone(), reasons: vec![NO_SNAPSHOT.into()] });
                continue;
            };
            if !sm.files.iter().any(|f| st.selection.uses(&f.name)) {
                excluded.push(Excluded { provider: st.id.clone(), reasons: vec![NONE_SELECTED.into()] });
            }
            if st.exclusion_scope == "global" {
                global.insert(st.id.clone());
            }
            let own_words = reg.defs.get(&st.id).into_iter().flat_map(|d| &d.rule_names);
            rule_names.extend(own_words.map(|n| GenRuleName {
                provider: st.id.clone(),
                part: n.part.clone(),
                category: n.category.clone(),
            }));
            for f in &sm.files {
                if f.name.contains('/') || f.name.starts_with('.') {
                    return gerr(format!("snapshot {}: unsafe file name {}", sm.id, f.name));
                }
                let known = st.selection.get(&f.name);
                databases.push(GenDatabase {
                    provider: st.id.clone(),
                    file: f.name.clone(),
                    selected: st.selection.uses(&f.name),
                    category: known.map(|d| d.category.clone()),
                    applies_to: known.map(|d| d.applies_to.clone()),
                });
                if !st.selection.uses(&f.name) {
                    if st.selection.chosen().is_none() {
                        left_out.push(format!("{} of {}", f.name, st.id));
                    }
                    continue;
                }
                let rel = format!("sources/{}/{}", st.id, f.name);
                let (size, sha256) = copy_verified(&sdir.join(&f.name), &stage.join(&rel), Some((f.size, &f.sha256)), gate)?;
                gen_sources.push(GenSource {
                    provider: st.id.clone(),
                    snapshot: Some(sm.id.clone()),
                    path: rel,
                    format: f.format.clone(),
                    size,
                    sha256,
                });
            }
        }
        databases.extend(included.left_out(reg));
        let bundled = |s: &GenSource| reg.defs.get(&s.provider).is_some_and(|d| d.acquisition.method == feeds::BUNDLED);
        let rule_set = if gen_sources.iter().any(bundled) { included.record(&gen_sources) } else { None };
        // Administrator custom rules (provider `local`). copy_verified checks the file type again
        // on the descriptor it copies from.
        let active = if own_rules == OwnRules::Active { current(paths)? } else { None };
        // A generation that does not record whose rules it has cannot say which are the own ones.
        let recorded = |id: &String| read_manifest(paths, id).map_or(true, |m| m.sources.iter().all(|s| !s.provider.is_empty()));
        let active = active.filter(recorded);
        let own = match active {
            Some(id) => {
                let own = compiled_own_rules(paths, &id)?;
                own_rules_not_compiled = rules_dir_differs(paths, &own, gate);
                own
            }
            None => rules_dir_files(paths).unwrap_or_default(),
        };
        for f in own {
            let rel = format!("sources/{LOCAL}/{}", f.name);
            let expect = f.expect.as_ref().map(|(size, sha)| (*size, sha.as_str()));
            let (size, sha256) = copy_verified(&f.src, &stage.join(&rel), expect, gate)?;
            gen_sources.push(GenSource { provider: LOCAL.into(), snapshot: None, path: rel, format: f.format, size, sha256 });
        }
        if reg.own_exclusions_are_global() && gen_sources.iter().any(|s| s.provider == LOCAL) {
            global.insert(LOCAL.into());
        }
        if gen_sources.is_empty() {
            return gerr(
                "All rule sources are switched off or have no files, and there are no rules of your own. Switch one on: enabled = true in feeds.d/NAME.toml, then imvscan signatures compile",
            );
        }
        let sources: Vec<Source> = gen_sources
            .iter()
            .map(|s| {
                let path = stage.join(&s.path);
                let format = Format::detect(&path).ok_or_else(|| GenError(format!("{}: unknown signature format", s.path)))?;
                Ok(Source { provider: s.provider.clone(), format, path })
            })
            .collect::<Result<_, GenError>>()?;
        // Parse the staged copies verified against the digests just recorded, in the same
        // read that parses them: the manifest can only describe what was compiled.
        let expect: Vec<Option<Expected>> = gen_sources.iter().map(|s| Some(Expected { size: s.size, sha256: s.sha256.clone() })).collect();
        fault_point("compile_before_parse");
        let rs = load_sources_verified(&sources, &expect, Vec::new(), &global, gate).map_err(|e| match e {
            VerifiedLoadError::Mismatch(i) => GenError(format!(
                "staged copy of {} changed before it was compiled; generation not published",
                gen_sources.get(i).map(|s| s.path.as_str()).unwrap_or("a source")
            )),
            VerifiedLoadError::Load(e) => GenError(e.0),
        })?;
        let not_executable: Vec<String> =
            gen_sources.iter().zip(&sources).filter(|(_, src)| !src.format.needed_at_scan()).map(|(g, _)| g.path.clone()).collect();
        if !rs.coverage.reconciled {
            return gerr("signature accounting does not reconcile; generation not published");
        }
        let compile_duration_ms = t0.elapsed().as_millis() as u64;
        let mut m = GenManifest {
            schema: GEN_SCHEMA.into(),
            id: id.clone(),
            created_at: now.into(),
            engine_version: env!("CARGO_PKG_VERSION").into(),
            yara_mode: crate::reporting::build_info().yara_mode.into(),
            sources: gen_sources,
            excluded_providers: excluded,
            global_exclusion_providers: global.iter().cloned().collect(),
            databases,
            rule_names,
            coverage: serde_json::json!({
                "by_provider": rs.coverage.by_provider,
                "by_format": rs.coverage.by_format,
                "totals": rs.coverage.totals,
                "exclusions": rs.coverage.exclusions,
                "reconciled": rs.coverage.reconciled,
                "sources": rs.coverage.sources,
            }),
            compile_duration_ms,
            load_timings: serde_json::to_value(&rs.timings).unwrap(),
            compiled_size_bytes: 0,
            load_peak_rss_bytes: crate::platform::peak_rss_bytes().unwrap_or(0),
            scan_load: Some(ScanLoad { version: SCAN_LOAD_VERSION, not_executable }),
            rule_set,
        };
        m.compiled_size_bytes = crate::platform::tree_size(&stage);
        let mp = stage.join("manifest.json");
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&mp).map_err(io(&mp))?;
        f.write_all(serde_json::to_string_pretty(&m).unwrap().as_bytes()).and_then(|_| f.sync_all()).map_err(io(&mp))?;
        fsync_dir(&stage.join("sources"))?;
        fsync_dir(&stage)?;
        Ok((m, rs))
    })();
    match result {
        Ok((manifest, rs)) => {
            Ok(Built { manifest, rs, own_rules_not_compiled, left_out, changes: Vec::new(), stage: Some((staging, stage)) })
        }
        Err(e) => {
            let _ = remove_tree(&staging, std::ffi::OsStr::new(&id));
            Err(e)
        }
    }
}

/// Activate (or pin/roll back to) an existing generation after full verification.
pub fn activate(paths: &Paths, id: &str, memory_budget_mib: u64, gate: &Gate) -> Result<(), GenError> {
    let _lock = lock(paths)?;
    activate_locked(paths, id, memory_budget_mib, gate)?;
    // The administrator wants these rules, also files that a compile had refused.
    for s in &read_manifest(paths, id)?.sources {
        if let Some(c) = s.snapshot.as_ref().and_then(|i| feeds::snapshot_content(paths, &s.provider, i)) {
            feeds::forget_rejection(paths, &s.provider, &c);
        }
    }
    record_choice(paths, id)
}

/// When the active generation was activated: every activation replaces the link.
pub fn activated_at(paths: &Paths) -> Option<String> {
    let (_, st) = crate::platform::open_path_nofollow(&current_link(paths)).ok()?;
    // Before 1970 is not a time of an activation: it is unknown.
    let t = std::time::Duration::new(u64::try_from(st.st_mtime).ok()?, u32::try_from(st.st_mtime_nsec).ok()?);
    Some(crate::platform::rfc3339_utc(std::time::UNIX_EPOCH + t))
}

fn record_choice(paths: &Paths, id: &str) -> Result<(), GenError> {
    let f = choice_file(paths);
    crate::platform::write_atomic(&f, id.as_bytes()).map_err(io(&f))
}

fn activate_locked(paths: &Paths, id: &str, memory_budget_mib: u64, gate: &Gate) -> Result<(), GenError> {
    // Asked first: the data of a provider that may not be used is not even read.
    let e = eligibility::check(paths, &read_checked(paths, id)?.1).of_generation();
    if !e.not_used.is_empty() {
        return gerr(format!(
            "generation {id} contains rules that may not be used ({}); not activated. Next: {}",
            e.reasons(),
            e.next_step(paths)
        ));
    }
    let (_, m) = verify(paths, id, gate)?;
    // R38: a generation whose measured load memory exceeds the configured budget is never activated.
    if memory_budget_mib > 0 && m.load_peak_rss_bytes > memory_budget_mib * 1024 * 1024 {
        return gerr(format!(
            "generation {id} needs about {} MiB to load (measured at compile), above limits.memory_budget_mib = {memory_budget_mib}; not activated",
            m.load_peak_rss_bytes / (1024 * 1024)
        ));
    }
    let tmp = paths.signatures.join(format!(".current.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(Path::new("generations").join(id), &tmp).map_err(io(&tmp))?;
    std::fs::rename(&tmp, current_link(paths)).map_err(io(&current_link(paths)))?;
    fsync_dir(&paths.signatures)
}

/// Read a generation manifest without re-hashing its sources (status, metrics).
/// Anything that *loads* rules uses `verify`/`load`, which re-hash what they use.
pub fn read_manifest(paths: &Paths, id: &str) -> Result<GenManifest, GenError> {
    if !valid_gen_id(id) {
        return gerr(format!("invalid generation id '{id}'"));
    }
    let mp = gens_dir(paths).join(id).join("manifest.json");
    parse_manifest(&mp)
}

/// Upper bound of a generation manifest: it lists sources and counts, not rules.
const MANIFEST_MAX: u64 = 64 << 20;

fn parse_manifest(mp: &Path) -> Result<GenManifest, GenError> {
    serde_json::from_slice(&crate::platform::read_regular(mp, true, MANIFEST_MAX).map_err(io(mp))?).map_err(io(mp))
}

#[derive(Debug, Serialize)]
pub struct HistoryEntry {
    pub id: String,
    pub active: bool,
    pub created_at: String,
    /// Program version that compiled the generation and counted its rules.
    pub engine_version: String,
    pub sources: usize,
    pub rules_active: u64,
    pub providers: Vec<String>,
    pub excluded_providers: Vec<String>,
    pub global_exclusion_providers: Vec<String>,
    pub load_peak_rss_bytes: u64,
    pub compiled_size_bytes: u64,
    /// Manifest readable (digests are checked by `signatures verify`).
    pub readable: bool,
    /// Providers of the generation that may not be used now: it cannot be activated.
    pub not_used: Vec<NotUsed>,
}

pub fn history(paths: &Paths) -> Result<Vec<HistoryEntry>, GenError> {
    let cur = current(paths)?;
    let now = Evaluator::new(paths);
    let mut out = Vec::new();
    for id in list(paths)?.into_iter().rev() {
        let active = cur.as_deref() == Some(id.as_str());
        match read_manifest(paths, &id) {
            Ok(m) => {
                let bp = m.coverage.get("by_provider").and_then(|v| v.as_object()).cloned().unwrap_or_default();
                let not_used = now.check(&m).of_generation().not_used;
                out.push(HistoryEntry {
                    id,
                    active,
                    rules_active: m.rules_active(),
                    created_at: m.created_at,
                    engine_version: m.engine_version,
                    sources: m.sources.len(),
                    providers: bp.keys().cloned().collect(),
                    excluded_providers: m.excluded_providers.iter().map(|e| e.provider.clone()).collect(),
                    global_exclusion_providers: m.global_exclusion_providers,
                    load_peak_rss_bytes: m.load_peak_rss_bytes,
                    compiled_size_bytes: m.compiled_size_bytes,
                    readable: true,
                    not_used,
                });
            }
            Err(_) => out.push(HistoryEntry {
                id,
                active,
                created_at: String::new(),
                engine_version: String::new(),
                sources: 0,
                rules_active: 0,
                providers: vec![],
                excluded_providers: vec![],
                global_exclusion_providers: vec![],
                load_peak_rss_bytes: 0,
                compiled_size_bytes: 0,
                readable: false,
                not_used: vec![],
            }),
        }
    }
    Ok(out)
}

/// Roll back to the newest generation older than the current one that verifies and
/// fits the memory budget, and whose rules may all be used now. Returns (from, to, the newer
/// generations passed over with the reason).
pub fn rollback(paths: &Paths, memory_budget_mib: u64, gate: &Gate) -> Result<(String, String, Vec<String>), GenError> {
    let _lock = lock(paths)?;
    let cur = current(paths)?.ok_or_else(|| GenError("no active generation to roll back from".into()))?;
    let mut errors = Vec::new();
    for id in list(paths)?.into_iter().rev().filter(|i| i.as_str() < cur.as_str()) {
        match activate_locked(paths, &id, memory_budget_mib, gate) {
            Ok(()) => {
                record_choice(paths, &id)?;
                return Ok((cur, id, errors));
            }
            Err(e) => errors.push(format!("{id}: {e}")),
        }
    }
    gerr(format!(
        "no earlier generation can be activated{}",
        if errors.is_empty() { String::new() } else { format!(" ({})", errors.join("; ")) }
    ))
}

#[cfg(test)]
mod fingerprint_tests {
    use super::*;

    /// Why each version of `text` was needed: "2: ...", "3: ..." in the comment above the constant.
    fn reasons(text: &str) -> Vec<u32> {
        let above = text.split("\npub const RESULT_SEMANTICS").next().unwrap();
        let comment: Vec<&str> = above.lines().rev().map_while(|l| l.strip_prefix("/// ")).collect();
        let words = comment.into_iter().rev().flat_map(str::split_whitespace);
        words.filter_map(|w| w.strip_suffix(':')?.parse().ok()).collect()
    }

    /// Two branches that each take the next version both write the same number, and a merge keeps
    /// one of them: every version from 2 has exactly one reason, and the last one is in use.
    #[test]
    fn every_version_of_the_result_semantics_has_one_reason() {
        let expected: Vec<u32> = (2..=RESULT_SEMANTICS).collect();
        assert_eq!(reasons(include_str!("mod.rs")), expected);
        let twice = "/// Other text\nfn f() {}\n/// Version, see x: y. 2: a\n/// b. 3: c. 3: d\npub const RESULT_SEMANTICS: u32 = 3;";
        assert_eq!(reasons(twice), [2, 3, 3], "a number that was taken twice is seen");
    }

    #[test]
    fn proc_locks_entry_matches_hex_device_and_decimal_inode() {
        use crate::platform::lock_entry_is;
        // `/proc/locks`: "1: FLOCK  ADVISORY  WRITE 4242 fd:01:131 0 EOF"
        assert!(lock_entry_is("fd:01:131", 0xfd, 1, 131));
        assert!(!lock_entry_is("fd:01:131", 0xfd, 1, 132));
        assert!(!lock_entry_is("fd:02:131", 0xfd, 1, 131));
        assert!(!lock_entry_is("FLOCK", 0xfd, 1, 131));
        assert!(!lock_entry_is("fd:01:131:9", 0xfd, 1, 131));
    }

    fn manifest() -> GenManifest {
        let src = |format: &str| GenSource {
            provider: "local".into(),
            snapshot: None,
            path: format!("sources/x.{format}"),
            format: format.into(),
            size: 1,
            sha256: "00".repeat(32),
        };
        GenManifest {
            schema: GEN_SCHEMA.into(),
            id: "g1".into(),
            created_at: "2026-12-06T00:00:00Z".into(),
            engine_version: "0.0.1".into(),
            yara_mode: "pulley".into(),
            sources: vec![src("hdb"), src("ndb"), src("yara")],
            excluded_providers: vec![],
            global_exclusion_providers: vec![],
            databases: vec![],
            rule_names: Vec::new(),
            coverage: serde_json::Value::Null,
            compile_duration_ms: 0,
            load_timings: serde_json::Value::Null,
            compiled_size_bytes: 0,
            load_peak_rss_bytes: 0,
            scan_load: None,
            rule_set: None,
        }
    }

    /// Regression (P3): the same generation scanned by a binary with different result
    /// semantics must not match the cached fingerprints of every class.
    #[test]
    fn running_engine_identity_changes_every_class_fingerprint() {
        let m = manifest();
        let a = fingerprints_for(&m, 1024, "0.0.1+rs1");
        let b = fingerprints_for(&m, 1024, "0.0.1+rs2");
        assert_ne!(a.hash, b.hash);
        assert_ne!(a.body, b.body);
        assert_ne!(a.yara, b.yara);
        assert_eq!(a, fingerprints_for(&m, 1024, "0.0.1+rs1"), "deterministic");
        assert_eq!(fingerprints(&m, 1024), fingerprints_for(&m, 1024, &engine_identity()));
    }

    /// A stored finding has the class of its database: with another one it must not be used again. An
    /// unknown category is malware, like none.
    #[test]
    fn the_class_of_a_database_is_part_of_its_fingerprint_only() {
        let with = |category: Option<&str>, applies_to: &str| {
            let mut m = manifest();
            m.databases = vec![GenDatabase {
                provider: "local".into(),
                file: "x.ndb".into(),
                selected: true,
                category: category.map(str::to_string),
                applies_to: Some(applies_to.into()),
            }];
            (fingerprints(&m, 1024), m.class_of(&m.sources[1]))
        };
        let none = (fingerprints(&manifest(), 1024), (FindingClass::Malware, false));
        for same in [with(None, "any"), with(Some("malware"), "any"), with(Some("phishing"), "mail"), with(Some("new"), "mail")] {
            assert_eq!(same, none);
        }
        let (pua, spam, mail) = (with(Some("pua"), "any"), with(Some("spam"), "any"), with(Some("pua"), "mail"));
        assert_eq!([pua.1, spam.1, mail.1], [(FindingClass::Pua, false), (FindingClass::Spam, true), (FindingClass::Pua, true)]);
        for x in [&pua, &spam, &mail] {
            assert_ne!(x.0.body, none.0.body);
            assert_eq!((&x.0.hash, &x.0.yara), (&none.0.hash, &none.0.yara));
        }
        assert_ne!(pua.0, mail.0);
        // The words of a provider change the results of its own files only.
        let word = |provider: &str| {
            let mut m = manifest();
            m.rule_names = vec![GenRuleName { provider: provider.into(), part: "Weak".into(), category: "vulnerability".into() }];
            fingerprints(&m, 1024)
        };
        assert_ne!(word("local"), none.0);
        assert_eq!(word("another"), none.0);
    }
}
