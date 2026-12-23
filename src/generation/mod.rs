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

use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::feeds::{self, LOCAL, Registry, sha256_file};
use crate::platform::failure::fault_point;
use crate::platform::paths::Paths;
use crate::signatures::{
    CoverageReport, Expected, Format, LoadTimings, RuleSet, Source, SourceCoverage, VerifiedLoadError, display_name, load_sources_verified,
};

pub const GEN_SCHEMA: &str = "imvscan-generation-1";

/// Version of the compile-time scan-load classification (`GenManifest::scan_load`).
/// A manifest without it, or with another version, is loaded in full.
pub const SCAN_LOAD_VERSION: u32 = 1;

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
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// Path relative to the generation directory.
    pub path: String,
    pub format: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Excluded {
    pub provider: String,
    pub reasons: Vec<String>,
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
}

impl GenManifest {
    /// This program version compiled the generation: its rule counts are those of a scan.
    pub fn by_this_program(&self) -> bool {
        self.engine_version == env!("CARGO_PKG_VERSION")
    }

    /// Executable rules counted at compile time.
    pub fn rules_active(&self) -> u64 {
        let by = self.coverage.get("by_provider").and_then(|v| v.as_object());
        by.map_or(0, |m| m.values().filter_map(|g| g.get("rules_active")?.as_u64()).sum())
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
/// text itself (a script always has one), not on a container magic in the file.
pub const RESULT_SEMANTICS: u32 = 5;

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
/// engine identity, body limit.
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
            .map(|s| format!("{}:{}:{}", s.provider, s.format, s.sha256))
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
        body: fp(&["ndb", "lmd_hex"], &format!("max_body={max_body}")),
        yara: fp(&["yara"], &format!("max_body={max_body};yara={}", m.yara_mode)),
    }
}

#[derive(Debug)]
pub struct GenError(pub String);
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
pub fn verify(paths: &Paths, id: &str) -> Result<(PathBuf, GenManifest), GenError> {
    let (dir, m) = read_checked(paths, id)?;
    for s in &m.sources {
        let p = dir.join(&s.path);
        // Test hook: a command that must not read source bodies fails here if it does.
        fault_point("generation_verify_read");
        let (size, sha) = sha256_file(&p).map_err(io(&p))?;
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

/// Whether a signature compile or activation holds `locks/signatures.lock` now, from the
/// kernel's lock table ([`crate::platform::lock_table`]): passive, no lock is taken (taking one, even shared,
/// could make a concurrent compile fail). `Ok(false)` when the lock file does not exist.
pub fn compile_lock_held(paths: &Paths) -> std::io::Result<bool> {
    let md = match crate::platform::open_path_nofollow(&paths.locks.join("signatures.lock")) {
        Ok((_, st)) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    // glibc's encoding of dev_t.
    let dev = md.st_dev;
    let (major, minor) = (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff), (dev & 0xff) | ((dev >> 12) & !0xff));
    let table = crate::platform::lock_table()?;
    Ok(table.lines().any(|l| l.split_whitespace().any(|t| lock_entry_is(t, major, minor, md.st_ino))))
}

/// `MAJOR:MINOR:INODE` of a `/proc/locks` line (major and minor in hex).
fn lock_entry_is(token: &str, major: u64, minor: u64, ino: u64) -> bool {
    let mut it = token.split(':');
    let (Some(a), Some(b), Some(c), None) = (it.next(), it.next(), it.next(), it.next()) else { return false };
    u64::from_str_radix(a, 16).ok() == Some(major) && u64::from_str_radix(b, 16).ok() == Some(minor) && c.parse::<u64>().ok() == Some(ino)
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

/// Load a generation (`pin` or the current one) into memory for scanning.
///
/// Reads and parses only the sources a scan needs (see `scan_skips`), each verified
/// against its manifest digest in the same streamed read that parses it; any mismatch
/// refuses the whole generation. Sources not read keep their compile-time accounting.
pub fn load(paths: &Paths, pin: Option<&str>) -> Result<(RuleSet, GenManifest), GenError> {
    let id = match pin {
        Some(p) => p.to_string(),
        None => current(paths)?.ok_or_else(|| GenError("no active signature generation (run `imvscan signatures compile`)".into()))?,
    };
    let (dir, m) = read_checked(paths, &id)?;
    let mut skip = scan_skips(&m)?.unwrap_or_else(|| vec![false; m.sources.len()]);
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
        recorded_coverage(&m).filter(|r| skipped.iter().all(|k| r.iter().any(|c| coverage_key(&c.provider, &c.source, &c.format) == *k)))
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
    let mut rs = load_sources_verified(&sources, &expect, Vec::new(), &global).map_err(|e| match e {
        VerifiedLoadError::Mismatch(i) => corrupt(&id, rel.get(i).copied().unwrap_or("a source")),
        VerifiedLoadError::Load(e) => GenError(e.0),
    })?;
    if let Some(recorded) = recorded {
        merge_recorded(&mut rs.coverage, recorded, &skipped);
    }
    rs.own_files = own_rule_files(paths);
    Ok((rs, m))
}

/// Digests of the YARA source files of this installation: every generation kept here and the
/// rules of the package. YARA only: its files carry the searched text itself. A manifest that
/// cannot be read contributes nothing, so its files are scanned and reported as any other file.
fn own_rule_files(paths: &Paths) -> std::collections::BTreeSet<String> {
    let mut out: std::collections::BTreeSet<String> = list(paths)
        .unwrap_or_default()
        .iter()
        .filter_map(|id| read_manifest(paths, id).ok())
        .flat_map(|m| m.sources)
        .filter(|s| s.provider != feeds::LOCAL && s.format == "yara")
        .map(|s| s.sha256)
        .collect();
    out.extend(feeds::bundled_files(paths).into_iter().filter(|f| f.format == "yara").map(|f| f.sha256));
    out
}

/// Copy `src` into the compiler's own staging file `dst` and return the size and digest of
/// the bytes copied. `src` is opened once (no symlink followed, regular file checked on
/// the descriptor) and hashed in the same pass that copies it, so the digest compared with
/// `expect` and recorded in the manifest is that of exactly what was staged: a file
/// replaced at `src` after the open is never read. On a mismatch the caller removes the
/// staging directory.
fn copy_verified(src: &Path, dst: &Path, expect: Option<(u64, &str)>) -> Result<(u64, String), GenError> {
    if let Some(parent) = dst.parent() {
        ensure_dir(parent)?;
    }
    let mut inp = crate::platform::open_regular(src, true).map_err(io(src))?;
    fault_point("compile_source_opened");
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(dst).map_err(io(dst))?;
    let (size, sha) = feeds::copy_hashed(&mut inp, &mut out).map_err(io(src))?;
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
fn need(paths: &Paths, reg: &Registry, now: &str) -> Result<Need, GenError> {
    let mut want = std::collections::BTreeSet::new();
    for st in reg.status(paths, &now[..10.min(now.len())]).iter().filter(|s| s.eligible) {
        if let Some((_, m)) = feeds::effective_snapshot(paths, st).map_err(|e| GenError(e.0))? {
            want.insert((st.id.clone(), m.id));
        }
    }
    if want.is_empty() {
        return Ok(Need::Nothing);
    }
    let has = |id: &str| -> Result<bool, GenError> {
        let have = read_manifest(paths, id)?.sources.into_iter().filter_map(|s| Some((s.provider, s.snapshot?))).collect();
        Ok(want == have)
    };
    let ours = |id: &str| -> Result<bool, GenError> { Ok(read_manifest(paths, id)?.by_this_program()) };
    let any = || -> Result<bool, GenError> { Ok(list(paths)?.iter().any(|id| has(id).unwrap_or(false))) };
    Ok(match current(paths)? {
        Some(cur) if has(&cur)? && ours(&cur)? => Need::Nothing,
        Some(cur) if chosen(paths).as_deref() == Some(cur.as_str()) && any()? => Need::Nothing,
        Some(_) => Need::Compile,
        None => match list(paths)?.into_iter().rev().find(|id| has(id).unwrap_or(false) && ours(id).unwrap_or(false)) {
            Some(id) if verify(paths, &id).is_ok() => Need::Activate(id),
            _ => Need::Compile,
        },
    })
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
}

/// How long [`provision`] waits for a compile or activation of another process.
const PROVISION_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Make the rules of the eligible providers the active generation, only if that is needed. Waits
/// for another compile and then looks again, so concurrent first scans all get the rules. The
/// administrator's own rules stay as they were last compiled.
pub fn provision(paths: &Paths, reg: &Registry, now: &str, memory_budget_mib: u64) -> Result<Provision, GenError> {
    let t0 = Instant::now();
    loop {
        let r = match need(paths, reg, now)? {
            Need::Nothing => return Ok(Provision::NotNeeded),
            Need::Activate(id) => {
                lock(paths).and_then(|_l| activate_locked(paths, &id, memory_budget_mib)).map(|()| Provision::Activated(id))
            }
            Need::Compile => {
                compile_with(paths, reg, now, true, memory_budget_mib, OwnRules::Active).map(|o| Provision::Compiled(Box::new(o)))
            }
        };
        match r {
            Err(e) if e.0 == LOCK_BUSY && t0.elapsed() < PROVISION_WAIT => std::thread::sleep(std::time::Duration::from_millis(200)),
            r => return r,
        }
    }
}

/// First use of this program version without a package script (portable archive, per-user state):
/// [`provision`], only when no generation is active or another program version compiled the
/// active one. A damaged active generation stays an error of the scan.
pub fn first_use(paths: &Paths, now: &str, memory_budget_mib: u64) -> Result<Provision, GenError> {
    if let Some(cur) = current(paths)?
        && read_manifest(paths, &cur).map_or(true, |m| m.by_this_program())
    {
        return Ok(Provision::NotNeeded);
    }
    let reg = Registry::load(paths).map_err(|e| GenError(e.0))?;
    provision(paths, &reg, now, memory_budget_mib)
}

pub struct CompileOutcome {
    pub manifest: GenManifest,
    pub activated: bool,
    pub coverage: CoverageReport,
    pub timings: LoadTimings,
    /// The administrator's rules were taken over from the active generation, and `rules.d` holds
    /// something else: edits that wait for an explicit compile.
    pub own_rules_not_compiled: bool,
}

impl CompileOutcome {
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
fn rules_dir_differs(paths: &Paths, compiled: &[OwnRule]) -> bool {
    let now = match rules_dir_files(paths) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return true,
    };
    now.len() != compiled.len()
        || now.iter().any(|f| {
            let was = compiled.iter().find(|c| c.name == f.name).and_then(|c| c.expect.as_ref());
            was.is_none_or(|was| sha256_file(&f.src).ok().as_ref() != Some(was))
        })
}

/// Compile the rules of the eligible providers and of `rules.d`, as the administrator asked.
pub fn compile(paths: &Paths, reg: &Registry, now: &str, activate_after: bool, memory_budget_mib: u64) -> Result<CompileOutcome, GenError> {
    compile_with(paths, reg, now, activate_after, memory_budget_mib, OwnRules::RulesDir)
}

fn compile_with(
    paths: &Paths,
    reg: &Registry,
    now: &str,
    activate_after: bool,
    memory_budget_mib: u64,
    own_rules: OwnRules,
) -> Result<CompileOutcome, GenError> {
    let _lock = lock(paths)?;
    let t0 = Instant::now();
    let gens = app_dir(&gens_dir(paths))?;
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
    let result = (|| {
        let today = &now[..10.min(now.len())];
        let mut gen_sources: Vec<GenSource> = Vec::new();
        let mut excluded = Vec::new();
        let mut global = std::collections::BTreeSet::new();
        for st in reg.status(paths, today) {
            let snap = feeds::effective_snapshot(paths, &st).map_err(|e| GenError(e.0))?;
            if !st.eligible {
                if snap.is_some() {
                    excluded.push(Excluded { provider: st.id.clone(), reasons: st.blocked_by.clone() });
                }
                continue;
            }
            let Some((sdir, sm)) = snap else {
                excluded.push(Excluded { provider: st.id.clone(), reasons: vec!["no imported snapshot".into()] });
                continue;
            };
            if st.exclusion_scope == "global" {
                global.insert(st.id.clone());
            }
            for f in &sm.files {
                if f.name.contains('/') || f.name.starts_with('.') {
                    return gerr(format!("snapshot {}: unsafe file name {}", sm.id, f.name));
                }
                let rel = format!("sources/{}/{}", st.id, f.name);
                let (size, sha256) = copy_verified(&sdir.join(&f.name), &stage.join(&rel), Some((f.size, &f.sha256)))?;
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
        // Administrator custom rules (provider `local`). copy_verified checks the file type again
        // on the descriptor it copies from.
        let active = if own_rules == OwnRules::Active { current(paths)? } else { None };
        let own = match active {
            Some(id) => {
                let own = compiled_own_rules(paths, &id)?;
                own_rules_not_compiled = rules_dir_differs(paths, &own);
                own
            }
            None => rules_dir_files(paths).unwrap_or_default(),
        };
        for f in own {
            let rel = format!("sources/{LOCAL}/{}", f.name);
            let expect = f.expect.as_ref().map(|(size, sha)| (*size, sha.as_str()));
            let (size, sha256) = copy_verified(&f.src, &stage.join(&rel), expect)?;
            gen_sources.push(GenSource { provider: LOCAL.into(), snapshot: None, path: rel, format: f.format, size, sha256 });
        }
        if gen_sources.is_empty() {
            return gerr("nothing to compile: no eligible provider snapshot and no local rules");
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
        let rs = load_sources_verified(&sources, &expect, Vec::new(), &global).map_err(|e| match e {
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
        let active: u64 = rs.coverage.by_provider.values().map(|g| g.rules_active).sum();
        if active == 0 {
            return gerr("no executable rule in any source; generation not published");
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
        };
        m.compiled_size_bytes = crate::platform::tree_size(&stage);
        let mp = stage.join("manifest.json");
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&mp).map_err(io(&mp))?;
        f.write_all(serde_json::to_string_pretty(&m).unwrap().as_bytes()).and_then(|_| f.sync_all()).map_err(io(&mp))?;
        fsync_dir(&stage.join("sources"))?;
        fsync_dir(&stage)?;
        fault_point("compile_before_publish");
        let dst = gens_dir(paths).join(&id);
        std::fs::rename(&stage, &dst).map_err(io(&dst))?;
        fsync_dir(&gens_dir(paths))?;
        // Read-only only after publication: moving a directory to another parent needs
        // write permission on the directory itself. Integrity rests on the digests.
        make_readonly(&gens, &id)?;
        Ok((m, rs))
    })();
    let (manifest, rs) = match result {
        Ok(x) => x,
        Err(e) => {
            let _ = remove_tree(&staging, std::ffi::OsStr::new(&id));
            return Err(e);
        }
    };
    fault_point("compile_before_activate");
    let mut activated = false;
    if activate_after {
        activate_locked(paths, &id, memory_budget_mib)?;
        // The newest rules are active again: an earlier choice of the administrator has ended.
        let _ = std::fs::remove_file(choice_file(paths));
        activated = true;
    }
    Ok(CompileOutcome { manifest, activated, coverage: rs.coverage, timings: rs.timings, own_rules_not_compiled })
}

/// Activate (or pin/roll back to) an existing generation after full verification.
pub fn activate(paths: &Paths, id: &str, memory_budget_mib: u64) -> Result<(), GenError> {
    let _lock = lock(paths)?;
    activate_locked(paths, id, memory_budget_mib)?;
    record_choice(paths, id)
}

fn record_choice(paths: &Paths, id: &str) -> Result<(), GenError> {
    let f = choice_file(paths);
    crate::platform::write_atomic(&f, id.as_bytes()).map_err(io(&f))
}

fn activate_locked(paths: &Paths, id: &str, memory_budget_mib: u64) -> Result<(), GenError> {
    let (_, m) = verify(paths, id)?;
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
}

pub fn history(paths: &Paths) -> Result<Vec<HistoryEntry>, GenError> {
    let cur = current(paths)?;
    let mut out = Vec::new();
    for id in list(paths)?.into_iter().rev() {
        let active = cur.as_deref() == Some(id.as_str());
        match read_manifest(paths, &id) {
            Ok(m) => {
                let bp = m.coverage.get("by_provider").and_then(|v| v.as_object()).cloned().unwrap_or_default();
                out.push(HistoryEntry {
                    id,
                    active,
                    created_at: m.created_at,
                    engine_version: m.engine_version,
                    sources: m.sources.len(),
                    rules_active: bp.values().map(|g| g.get("rules_active").and_then(|x| x.as_u64()).unwrap_or(0)).sum(),
                    providers: bp.keys().cloned().collect(),
                    excluded_providers: m.excluded_providers.iter().map(|e| e.provider.clone()).collect(),
                    global_exclusion_providers: m.global_exclusion_providers,
                    load_peak_rss_bytes: m.load_peak_rss_bytes,
                    compiled_size_bytes: m.compiled_size_bytes,
                    readable: true,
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
            }),
        }
    }
    Ok(out)
}

/// Roll back to the newest generation older than the current one that verifies and
/// fits the memory budget. Returns (from, to).
pub fn rollback(paths: &Paths, memory_budget_mib: u64) -> Result<(String, String), GenError> {
    let _lock = lock(paths)?;
    let cur = current(paths)?.ok_or_else(|| GenError("no active generation to roll back from".into()))?;
    let mut errors = Vec::new();
    for id in list(paths)?.into_iter().rev().filter(|i| i.as_str() < cur.as_str()) {
        match activate_locked(paths, &id, memory_budget_mib) {
            Ok(()) => {
                record_choice(paths, &id)?;
                return Ok((cur, id));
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

    #[test]
    fn proc_locks_entry_matches_hex_device_and_decimal_inode() {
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
            coverage: serde_json::Value::Null,
            compile_duration_ms: 0,
            load_timings: serde_json::Value::Null,
            compiled_size_bytes: 0,
            load_peak_rss_bytes: 0,
            scan_load: None,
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
}
