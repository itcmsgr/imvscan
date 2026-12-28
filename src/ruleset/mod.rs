// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Signed rule sets (package imvscan-rules or a downloaded archive): signature, integrity, version, and installation of a downloaded set
// Implements: ADR-037, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — rule set format, checks and installation
// =============================================================================
//! A rule set is a directory:
//!
//! ```text
//! rule-set.json       version, lowest program version, size and SHA-256 of every other file
//! rule-set.json.asc   detached OpenPGP signature over rule-set.json
//! release-key.asc     public key; may bring new signing keys below the same main key
//! signatures/<provider>/...
//! ```
//!
//! It comes as a DEB, an RPM or an archive; the check is the same for all of them, needs no
//! network and starts no program. A set that fails a check is never used, not even in part.

mod known;
pub mod openpgp;

pub use known::revoked as known_revoked;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::platform::paths::{Paths, TrustPolicy};
use crate::signatures::Format;

pub const SCHEMA: &str = "imvscan-rule-set-1";
pub const MANIFEST: &str = "rule-set.json";
pub const SIGNATURE: &str = "rule-set.json.asc";
pub const KEY: &str = "release-key.asc";

/// Limits. The free rules of today have about 100 files and 1 MiB.
const MAX_FILES: usize = 2_000;
const MAX_FILE: u64 = 16 << 20;
const MAX_TOTAL: u64 = 64 << 20;
const MAX_MANIFEST: u64 = 1 << 20;
const MAX_KEY: u64 = 64 << 10;
/// Most days between the date in the version and the signature; packaging/rules.py has the same number.
const MAX_DAYS_APART: i64 = 3;
/// Largest archive that is read.
pub const MAX_ARCHIVE: u64 = 32 << 20;

/// Fingerprint of the main release key and the public key, part of the program. Without a
/// fingerprint in the file this build accepts no signed set.
const RELEASE_FINGERPRINT: &str = include_str!("../../data/release-key/fingerprint");
const RELEASE_KEY: &str = include_str!("../../data/release-key/release-key.asc");

/// Version of a rule set: date and counter, `20270115.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    date: u32,
    count: u32,
}

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let (date, count) = s.split_once('.')?;
        let digits = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0');
        if date.len() != 8 || !digits(date, 8) || !digits(count, 4) {
            return None;
        }
        let v = Version { date: date.parse().ok()?, count: count.parse().ok()? };
        crate::feeds::validity::day_number(&v.date()).map(|_| v)
    }

    /// YYYY-MM-DD.
    pub fn date(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.date / 10_000, self.date / 100 % 100, self.date % 100)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.date, self.count)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    pub schema: String,
    pub version: String,
    /// Lowest version of the program that can use the set.
    pub min_program: String,
    /// What is known of each source, sorted by id. Empty in a list from before 0.3.0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SetSource>,
    /// Every file except the three at the top, sorted by path.
    pub files: Vec<SetFile>,
}

/// One source of rules, as whoever made the set saw it. This program adds nothing to it and never fills in a value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetSource {
    pub id: String,
    /// Commit of the source that the files come from.
    pub revision: String,
    /// Day of that commit: the age of the content.
    pub revision_date: String,
    pub licence: String,
    pub rules: u64,
    /// Version of the set in which this content came first.
    pub since: String,
    /// Day on which the source was last compared with the set.
    pub checked_at: String,
    /// Until when that comparison counts as recent.
    pub valid_until: String,
    /// The source is not used any more, and why. The set then has no file of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<String>,
}

impl RuleSet {
    pub fn file(&self, path: &str) -> Option<&SetFile> {
        self.files.binary_search_by(|f| f.path.as_str().cmp(path)).ok().map(|i| &self.files[i])
    }

    pub fn yara(&self) -> impl Iterator<Item = &SetFile> {
        self.files.iter().filter(|f| Format::detect(Path::new(&f.path)) == Some(Format::Yara))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

/// Why a rule set is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSetError {
    /// This build of the program has no release key.
    NoReleaseKey,
    /// Missing, wrong or not permitted signature.
    Signature(String),
    /// The signature is genuine, but its key is revoked.
    Revoked(String),
    /// The list of what is known about revoked keys cannot be used.
    KeyStore {
        file: PathBuf,
        why: String,
        /// Only the right to read it is missing: nothing is lost.
        denied: bool,
    },
    /// A file is missing, changed or not in the list; or the list is not valid.
    Integrity(String),
    /// Older than, or the same as, what is installed.
    NotNewer {
        offered: String,
        installed: String,
    },
    /// The set needs a newer program.
    Program {
        needs: String,
    },
    /// The archive cannot be read, or is larger than permitted.
    Archive(String),
    Io(String),
}

impl RuleSetError {
    /// One word for reports.
    pub fn state(&self) -> &'static str {
        match self {
            RuleSetError::NoReleaseKey => "no_release_key",
            RuleSetError::Signature(_) => "signature_refused",
            RuleSetError::Revoked(_) => "revoked",
            RuleSetError::KeyStore { .. } => "key_list_damaged",
            RuleSetError::Integrity(_) => "damaged",
            RuleSetError::NotNewer { .. } => "not_newer",
            RuleSetError::Program { .. } => "program_too_old",
            RuleSetError::Archive(_) => "archive_refused",
            RuleSetError::Io(_) => "unreadable",
        }
    }
}

impl std::fmt::Display for RuleSetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleSetError::NoReleaseKey => f.write_str(
                "signed rule updates are not available in this version of imvscan: it has no key to check them. New rules come with a new imvscan package",
            ),
            RuleSetError::Signature(s) => write!(f, "signature not accepted: {s}"),
            RuleSetError::Revoked(s) => write!(f, "REVOKED: {s}"),
            RuleSetError::KeyStore { file, why, denied } => {
                write!(
                    f,
                    "the list of revoked keys {} cannot be used: {why}. No signed rule set is accepted without it. ",
                    file.display()
                )?;
                if *denied {
                    return f.write_str(
                        "Run the command as root, or correct the permissions. Do not remove the file: it holds the revoked keys",
                    );
                }
                write!(
                    f,
                    "First install the newest version of imvscan: it knows the revoked keys, and an older one would accept them again. Only then remove {} and install the newest rule set",
                    file.parent().unwrap_or(file).display()
                )
            }
            RuleSetError::Integrity(s) => write!(f, "the rule set is damaged: {s}"),
            RuleSetError::NotNewer { offered, installed } => write!(f, "rule set {offered} is not newer than the installed {installed}"),
            RuleSetError::Program { needs } => {
                write!(f, "the rule set needs imvscan {needs} or newer; this is {}", env!("CARGO_PKG_VERSION"))
            }
            RuleSetError::Archive(s) => write!(f, "the archive cannot be used: {s}"),
            RuleSetError::Io(s) => f.write_str(s),
        }
    }
}
impl std::error::Error for RuleSetError {}

type Result<T> = std::result::Result<T, RuleSetError>;

fn damaged<T>(s: impl Into<String>) -> Result<T> {
    Err(RuleSetError::Integrity(s.into()))
}

/// The fingerprint in a file whose other lines are comments.
pub(crate) fn fingerprint(file: &str) -> Option<String> {
    file.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).map(String::from)
}

/// Which key is trusted, and the time against which signatures are checked.
#[derive(Debug, Clone)]
pub struct Trust {
    main_key: String,
    armored: String,
    now: u32,
    /// Copies of the public key from accepted sets.
    more: Vec<String>,
    revoked: Vec<openpgp::Revocation>,
}

impl Trust {
    /// The release key of this build.
    pub fn release() -> Result<Trust> {
        let (main_key, armored) = match crate::platform::failure::test_release_key() {
            Some((f, k)) => (Some(f), k),
            None => (fingerprint(RELEASE_FINGERPRINT), RELEASE_KEY.into()),
        };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        Ok(Trust::new(&main_key.ok_or(RuleSetError::NoReleaseKey)?, &armored, u32::try_from(now).unwrap_or(u32::MAX)))
    }

    /// Another key. Tests use it with a key that they make themselves.
    pub fn new(main_key: &str, armored: &str, now: u32) -> Trust {
        Trust { main_key: main_key.to_ascii_lowercase(), armored: armored.into(), now, more: Vec::new(), revoked: Vec::new() }
    }
}

/// Whether this build can check signed rule sets at all. Only for words: every use of a set asks [`Trust::release`].
pub fn updates_available() -> bool {
    Trust::release().is_ok()
}

/// A set that passed every check.
#[derive(Debug, Clone)]
pub struct Verified {
    pub set: RuleSet,
    pub version: Version,
    pub signer: openpgp::Signer,
    /// The public key file of the set.
    key_file: String,
}

/// Where the files of a set are.
enum Files<'a> {
    Dir(&'a Path),
    Memory(&'a BTreeMap<String, Vec<u8>>),
}

impl Files<'_> {
    /// `None`: there is no such file.
    fn read(&self, name: &str, cap: u64) -> Result<Option<Vec<u8>>> {
        match self {
            Files::Memory(m) => match m.get(name) {
                Some(d) if d.len() as u64 > cap => damaged(format!("{name} is larger than permitted")),
                d => Ok(d.cloned()),
            },
            Files::Dir(d) => match crate::platform::read_regular(&d.join(name), true, cap) {
                Ok(d) => Ok(Some(d)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(RuleSetError::Io(format!("{}: {e}", d.join(name).display()))),
            },
        }
    }

    fn names(&self) -> Result<Vec<String>> {
        match self {
            Files::Memory(m) => Ok(m.keys().cloned().collect()),
            Files::Dir(d) => {
                let mut v = Vec::new();
                list_files(d, "", 0, &mut v)?;
                Ok(v)
            }
        }
    }
}

fn list_files(dir: &Path, prefix: &str, depth: u32, out: &mut Vec<String>) -> Result<()> {
    let io = |e: std::io::Error| RuleSetError::Io(format!("{}: {e}", dir.display()));
    for e in std::fs::read_dir(dir).map_err(io)? {
        let e = e.map_err(io)?;
        let name = format!("{prefix}{}", e.file_name().to_string_lossy());
        let t = e.file_type().map_err(io)?;
        if t.is_dir() && depth < 4 {
            list_files(&e.path(), &format!("{name}/"), depth + 1, out)?;
        } else if t.is_file() && out.len() <= MAX_FILES {
            out.push(name);
        } else {
            return damaged(format!("{name} does not belong to the set"));
        }
    }
    Ok(())
}

/// A relative path of plain names; never one that leaves the directory.
fn valid_path(p: &str) -> bool {
    p.len() <= 200
        && p.split('/').count() <= 4
        && p.split('/')
            .all(|c| !c.is_empty() && !c.starts_with('.') && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)))
}

fn program_version(s: &str) -> Option<[u32; 3]> {
    let mut it = s.split('.').map(|p| p.parse::<u32>().ok());
    let v = [it.next()??, it.next()??, it.next()??];
    it.next().is_none().then_some(v)
}

fn text(name: &str, d: Vec<u8>) -> Result<String> {
    String::from_utf8(d).map_err(|_| RuleSetError::Signature(format!("{name} is not a text file")))
}

/// The signature first; nothing of the list is believed before that.
fn signed_list(files: &Files<'_>, trust: &Trust) -> Result<Verified> {
    let need = |name: &str, cap| files.read(name, cap)?.ok_or_else(|| RuleSetError::Signature(format!("{name} is missing")));
    let list = need(MANIFEST, MAX_MANIFEST)?;
    let sig = text(SIGNATURE, need(SIGNATURE, MAX_KEY)?)?;
    let theirs = text(KEY, need(KEY, MAX_KEY)?)?;
    let refuse = RuleSetError::Signature;
    let mut keys = trust.keys().map_err(refuse)?;
    keys.extend(openpgp::read_keys(&theirs, &trust.main_key).map_err(refuse)?);
    let signer = openpgp::verify(&list, &sig, &keys, trust.now)
        .map_err(|r| if r.revoked { RuleSetError::Revoked(r.text) } else { RuleSetError::Signature(r.text) })?;
    if let Some(why) = trust.revoked_by(&signer) {
        return Err(RuleSetError::Revoked(why));
    }

    let bad = |s: &str| RuleSetError::Integrity(format!("{MANIFEST}: {s}"));
    #[derive(Deserialize)]
    struct Head {
        schema: String,
        min_program: String,
    }
    // A later format says which program can read it.
    let head: Head = serde_json::from_slice(&list).map_err(|e| bad(&e.to_string()))?;
    let (needs, have) = (program_version(&head.min_program), program_version(env!("CARGO_PKG_VERSION")));
    if needs.ok_or_else(|| bad("min_program is not a version"))? > have.unwrap_or_default() {
        return Err(RuleSetError::Program { needs: head.min_program });
    }
    if head.schema != SCHEMA {
        return Err(bad("unknown format"));
    }
    let set: RuleSet = serde_json::from_slice(&list).map_err(|e| bad(&e.to_string()))?;
    let version = Version::parse(&set.version).ok_or_else(|| bad("the version is not YYYYMMDD.N"))?;
    // The signer chooses both. Together they cannot say that an old key signed a new set, or that a set is from a
    // far future and newer than everything that will come.
    let signed = i64::from(signer.signed_at) / 86_400;
    if crate::feeds::validity::day_number(&version.date()).is_none_or(|d| (d - signed).abs() > MAX_DAYS_APART) {
        let day = crate::platform::rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(signer.signed_at.into()));
        return Err(RuleSetError::Signature(format!(
            "the date of version {version} and the day of the signature, {}, are more than {MAX_DAYS_APART} days apart",
            &day[..10]
        )));
    }
    if set.files.is_empty() || set.files.len() > MAX_FILES {
        return Err(bad("no files, or too many"));
    }
    if !set.files.windows(2).all(|w| w[0].path < w[1].path) {
        return Err(bad("the files are not in order, or one is named twice"));
    }
    if !set.files.iter().all(|f| valid_path(&f.path) && f.path.starts_with("signatures/") && f.size <= MAX_FILE) {
        return Err(bad("a file has a name or size that is not permitted"));
    }
    if set.files.iter().map(|f| f.size).sum::<u64>() > MAX_TOTAL {
        return Err(bad("the set is larger than permitted"));
    }
    if let Some(why) = sources_problem(&set, version) {
        return Err(bad(why));
    }
    Ok(Verified { set, version, signer, key_file: theirs })
}

/// Why the entries of the sources cannot be right.
fn sources_problem(set: &RuleSet, version: Version) -> Option<&'static str> {
    let s = &set.sources;
    if s.is_empty() {
        return None;
    }
    let plain = |t: &str, max: usize| !t.trim().is_empty() && t.len() <= max && !t.chars().any(char::is_control);
    let day = crate::feeds::validity::day_number;
    if !s.windows(2).all(|w| w[0].id < w[1].id) {
        return Some("the sources are not in order, or one is named twice");
    }
    for x in s {
        let hex = x.revision.len() == 40 && x.revision.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex || !plain(&x.licence, 100) || !x.withdrawn.as_deref().is_none_or(|w| plain(w, 300)) {
            return Some("a source has a value that is not permitted");
        }
        let (Some(_), Some(checked), Some(until)) = (day(&x.revision_date), day(&x.checked_at), day(&x.valid_until)) else {
            return Some("a source has a date that is not YYYY-MM-DD");
        };
        if until < checked {
            return Some("a source is valid until a day before its check");
        }
        if Version::parse(&x.since).is_none_or(|v| v > version) {
            return Some("a source has content from a later version than the set");
        }
    }
    let with_files: std::collections::BTreeSet<&str> = set.files.iter().filter_map(|f| f.path.split('/').nth(1)).collect();
    let used: std::collections::BTreeSet<&str> = s.iter().filter(|x| x.withdrawn.is_none()).map(|x| x.id.as_str()).collect();
    (with_files != used).then_some("the sources are not those of the files")
}

/// Every file of the list is there and unchanged, and there is no other file.
fn integrity(files: &Files<'_>, set: &RuleSet) -> Result<()> {
    for name in files.names()? {
        if ![MANIFEST, SIGNATURE, KEY].contains(&name.as_str()) && set.file(&name).is_none() {
            return damaged(format!("{name} does not belong to the set"));
        }
    }
    for f in &set.files {
        let Some(data) = files.read(&f.path, MAX_FILE)? else {
            return damaged(format!("{} is missing", f.path));
        };
        if data.len() as u64 != f.size || format!("{:x}", Sha256::digest(&data)) != f.sha256 {
            return damaged(format!("{} was changed", f.path));
        }
    }
    Ok(())
}

/// Check the set in a directory (package or installed download). `None`: there is no set.
///
/// Who uses a file afterwards compares it again with the SHA-256 in the result.
pub fn verify_dir(dir: &Path, trust: &Trust) -> Result<Option<Verified>> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(RuleSetError::Io(format!("{}: {e}", dir.display()))),
        Ok(m) if !m.is_dir() => return damaged(format!("{} is not a directory", dir.display())),
        Ok(_) => {}
    }
    let files = Files::Dir(dir);
    let v = signed_list(&files, trust)?;
    integrity(&files, &v.set)?;
    Ok(Some(v))
}

/// The files of the set in an archive imvscan-rules-V.tar.gz, by path inside the set. Everything
/// outside `usr/share/imvscan-rules` (licence, documents) is passed over.
fn read_archive(archive: std::fs::File) -> Result<BTreeMap<String, Vec<u8>>> {
    let bad = |s: &str| RuleSetError::Archive(s.to_string());
    if archive.metadata().map_err(|e| RuleSetError::Io(e.to_string()))?.len() > MAX_ARCHIVE {
        return Err(bad("it is larger than permitted"));
    }
    let limit = MAX_TOTAL + (MAX_FILES as u64 + 64) * 1024;
    let mut tar = flate2::read::GzDecoder::new(archive.take(MAX_ARCHIVE)).take(limit);
    let (mut out, mut head, mut entries) = (BTreeMap::new(), [0u8; 512], 0);
    loop {
        tar.read_exact(&mut head).map_err(|_| bad("it is incomplete or not a tar.gz file"))?;
        if head.iter().all(|b| *b == 0) {
            break;
        }
        entries += 1;
        let field = |r: std::ops::Range<usize>| {
            let f = &head[r];
            std::str::from_utf8(&f[..f.iter().position(|b| *b == 0).unwrap_or(f.len())]).map_err(|_| bad("a name is not text"))
        };
        let octal = |r| field(r).and_then(|s| u64::from_str_radix(s.trim_matches(' '), 8).map_err(|_| bad("a header is not valid")));
        let sum: u64 = head.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) }).sum();
        if octal(148..156)? != sum || &head[257..262] != b"ustar" || entries > MAX_FILES + 64 {
            return Err(bad("a header is not valid"));
        }
        let (size, name, prefix) = (octal(124..136)?, field(0..100)?, field(345..500)?);
        let path = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
        match head[156] {
            b'5' if size == 0 => continue,
            b'0' if size <= MAX_FILE => {}
            _ => return Err(RuleSetError::Archive(format!("{path:?} is not a plain file, or too large"))),
        }
        let mut data = Vec::new();
        (&mut tar).take(size.next_multiple_of(512)).read_to_end(&mut data).map_err(|_| bad("it is damaged"))?;
        if data.len() as u64 != size.next_multiple_of(512) {
            return Err(bad("it is incomplete"));
        }
        data.truncate(size as usize);
        // <top directory>/usr/share/imvscan-rules/<path>
        let inside = path.split_once('/').and_then(|(_, p)| p.strip_prefix("usr/share/imvscan-rules/"));
        if let Some(p) = inside
            && (!valid_path(p) || out.insert(p.to_string(), data).is_some())
        {
            return Err(RuleSetError::Archive(format!("{path:?} is not a permitted name, or is there twice")));
        }
    }
    // The end of the gzip stream has a checksum: read up to it.
    std::io::copy(&mut tar, &mut std::io::sink()).map_err(|_| bad("it is damaged"))?;
    Ok(out)
}

/// A step of [`install`] that ended well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Signature,
    Integrity,
}

#[derive(Debug, Clone)]
pub struct Installed {
    pub version: Version,
    pub path: PathBuf,
    pub signer: openpgp::Signer,
}

/// Where a set of free rules comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The program package itself: its rules are the baseline, which needs no signature check.
    Program,
    /// The package imvscan-rules.
    Package,
    /// An archive that imvscan-update installed.
    Download,
}

impl Origin {
    pub fn text(self) -> &'static str {
        match self {
            Origin::Program => "the program package",
            Origin::Package => "the package imvscan-rules",
            Origin::Download => "a download",
        }
    }
}

/// A signed set on this system, with the result of its check.
#[derive(Debug)]
pub struct Found {
    pub origin: Origin,
    pub dir: PathBuf,
    pub result: Result<Verified>,
}

impl Found {
    /// The version that the set claims; for a refused one it is not proven.
    pub fn claimed(&self) -> Option<Version> {
        self.result.as_ref().map_or_else(|_| claimed(self.origin, &self.dir), |v| Some(v.version))
    }
}

/// The rules of the program package and every signed set.
#[derive(Debug, Default)]
pub struct Sets {
    pub program: Option<Version>,
    /// The sources of the rules in the program package.
    program_sources: Vec<SetSource>,
    pub signed: Vec<Found>,
    /// The list of revoked keys cannot be used. Every signed set is refused for this reason.
    pub problem: Option<RuleSetError>,
    /// The release key with everything that is known about it. `None`: no key, or `problem`.
    trust: Option<Trust>,
}

impl Sets {
    /// Look for signed sets and check them with the release key of this build. Without a set there is
    /// nothing to check.
    pub fn read(paths: &Paths) -> Sets {
        Sets::check(paths, signed_dirs(paths), Trust::release().and_then(|t| t.with_known(paths)))
    }

    pub fn with(paths: &Paths, trust: &Trust) -> Sets {
        Sets::check(paths, signed_dirs(paths), trust.clone().with_known(paths))
    }

    fn check(paths: &Paths, dirs: Vec<(Origin, PathBuf)>, trust: Result<Trust>) -> Sets {
        let (program, program_sources) = (baseline(paths), baseline_sources(paths));
        let mut trust = match trust {
            Ok(t) => t,
            Err(e) => {
                let signed = dirs.into_iter().map(|(origin, dir)| Found { origin, dir, result: Err(e.clone()) }).collect();
                let problem = matches!(e, RuleSetError::KeyStore { .. }).then_some(e);
                return Sets { program, program_sources, signed, problem, trust: None };
            }
        };
        let one = |origin: Origin, dir: &Path, trust: &Trust| {
            let result = match verify_dir(dir, trust).transpose()? {
                Ok(v) if origin == Origin::Download && claimed(origin, dir) != Some(v.version) => {
                    damaged("the directory has the name of another version")
                }
                r => r,
            };
            Some(Found { origin, dir: dir.to_path_buf(), result })
        };
        // The key file of one set can revoke the key of another: again, until nothing new comes.
        loop {
            let signed: Vec<Found> = dirs.iter().filter_map(|(o, d)| one(*o, d, &trust)).collect();
            let known = trust.more.len();
            for v in signed.iter().filter_map(|f| f.result.as_ref().ok()) {
                trust.learn(&v.key_file);
            }
            if trust.more.len() == known {
                return Sets { program, program_sources, signed, problem: None, trust: Some(trust) };
            }
        }
    }

    /// Keep what the accepted sets and the program say about the release key, before a set is used. A damaged list
    /// is left as it is: it is reported, and no signed set is accepted.
    pub fn remember(&self, paths: &Paths) -> Result<()> {
        let accepted = self.signed.iter().any(|f| f.result.is_ok());
        self.trust.as_ref().map_or(Ok(()), |t| t.remember(paths, accepted))
    }

    /// Why the key of these rules counts as revoked, if it does.
    pub fn revoked(&self, s: &openpgp::Signer) -> Option<String> {
        self.trust.as_ref()?.revoked_by(s)
    }

    /// The signed set to use: the highest version that passes every check, if it is newer than the
    /// rules of the program package.
    pub fn best(&self) -> Option<(&Found, &Verified)> {
        let good = self.signed.iter().filter_map(|f| Some((f, f.result.as_ref().ok()?)));
        good.filter(|(_, v)| Some(v.version) > self.program).max_by_key(|(_, v)| v.version)
    }

    pub fn best_version(&self) -> Option<Version> {
        self.best().map(|(_, v)| v.version).or(self.program)
    }

    /// The sources of that set.
    pub fn best_sources(&self) -> &[SetSource] {
        self.best().map_or(&self.program_sources, |(_, v)| &v.set.sources)
    }

    pub fn refused(&self) -> impl Iterator<Item = (&Found, &RuleSetError)> {
        self.signed.iter().filter_map(|f| Some((f, f.result.as_ref().err()?)))
    }
}

/// The places of signed sets that exist. Nothing is checked.
fn signed_dirs(paths: &Paths) -> Vec<(Origin, PathBuf)> {
    let mut v = Vec::new();
    if paths.share_rules.symlink_metadata().is_ok() {
        v.push((Origin::Package, paths.share_rules.clone()));
    }
    let entries = std::fs::read_dir(&paths.rule_sets).into_iter().flatten().flatten().map(|e| e.path());
    v.extend(entries.map(|p| (Origin::Download, p)).filter(|(o, p)| claimed(*o, p).is_some()));
    v
}

/// The version that a set gives itself, without a check.
fn claimed(origin: Origin, dir: &Path) -> Option<Version> {
    match origin {
        Origin::Download => Version::parse(&dir.file_name()?.to_string_lossy()),
        _ => version_in(&dir.join(MANIFEST)),
    }
}

/// Whether a set that claims to be newer than `than` is on this system, or one whose version cannot be
/// read. Without a check and cheap: a scan asks this, and only then looks closer.
pub fn offers_newer(paths: &Paths, than: Option<Version>) -> bool {
    baseline(paths) > than || signed_dirs(paths).iter().any(|(o, d)| claimed(*o, d).is_none_or(|v| Some(v) > than))
}

/// The highest version among the rules of the program package, the package imvscan-rules and the
/// downloaded sets. A signed set counts only if it passes every check: a damaged one must not stop
/// a repair by an update.
pub fn newest_installed(paths: &Paths, trust: &Trust) -> Option<Version> {
    Sets::with(paths, trust).best_version()
}

/// SHA-256 of the YARA files in the good signed sets that are not `in_use`: a scan of the whole system
/// meets them. A set that is refused gives nothing.
pub fn yara_of_other_sets(paths: &Paths, in_use: Option<Version>) -> Vec<String> {
    let other: Vec<_> = signed_dirs(paths).into_iter().filter(|(o, d)| claimed(*o, d) != in_use).collect();
    if other.is_empty() {
        return Vec::new();
    }
    let sets = Sets::check(paths, other, Trust::release().and_then(|t| t.with_known(paths)));
    sets.signed.iter().filter_map(|f| f.result.as_ref().ok()).flat_map(|v| v.set.yara()).map(|f| f.sha256.clone()).collect()
}

/// Version of the rules in the program package.
pub fn baseline(paths: &Paths) -> Option<Version> {
    version_in(&paths.baseline_set)
}

/// The sources of the rules in the program package. A list that is not in order names none.
fn baseline_sources(paths: &Paths) -> Vec<SetSource> {
    let read = || {
        let d = crate::platform::read_regular(&paths.baseline_set, true, MAX_MANIFEST).ok()?;
        let set: RuleSet = serde_json::from_slice(&d).ok()?;
        sources_problem(&set, Version::parse(&set.version)?).is_none().then_some(set.sources)
    };
    read().unwrap_or_default()
}

fn version_in(list: &Path) -> Option<Version> {
    #[derive(Deserialize)]
    struct Head {
        version: String,
    }
    let d = crate::platform::read_regular(list, true, MAX_MANIFEST).ok()?;
    serde_json::from_slice::<Head>(&d).ok().and_then(|h| Version::parse(&h.version))
}

/// Begin of the name of a set that is being written.
const STAGING: &str = ".staging-";

/// What a killed run left behind.
fn remove_staging(base: &Path) {
    for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().starts_with(STAGING) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Check a downloaded archive and install its set below the state directory. It becomes active
/// with the next `generation::provision`. `expected`: the version that was asked for; another one is
/// refused. After an error nothing has changed. The caller lets only one run at a time do this.
pub fn install(
    paths: &Paths,
    trust: &Trust,
    expected: Option<Version>,
    archive: std::fs::File,
    step: &mut dyn FnMut(Step),
) -> Result<Installed> {
    remove_staging(&paths.rule_sets);
    let data = read_archive(archive)?;
    let files = Files::Memory(&data);
    let installed = Sets::with(paths, trust);
    let mut trust = match installed {
        Sets { problem: Some(e), .. } => return Err(e),
        Sets { trust: Some(t), .. } => t,
        _ => trust.clone(),
    };
    let v = signed_list(&files, &trust)?;
    step(Step::Signature);
    if let Some(e) = expected.filter(|e| *e != v.version) {
        return Err(RuleSetError::Archive(format!("it holds rule set {}, not {e}", v.version)));
    }
    integrity(&files, &v.set)?;
    // What this set says about the release key counts at once: a set of a stolen key does not stand in its way.
    trust.learn(&v.key_file);
    let have = Sets::check(paths, signed_dirs(paths), Ok(trust.clone())).best_version();
    if let Some(have) = have.filter(|have| *have >= v.version) {
        return Err(RuleSetError::NotNewer { offered: v.version.to_string(), installed: have.to_string() });
    }
    step(Step::Integrity);
    trust.remember(paths, true)?;

    let base = &paths.rule_sets;
    crate::platform::ensure_dir(base, 0o750, &TrustPolicy::for_process()).map_err(|e| RuleSetError::Io(e.to_string()))?;
    let (name, staging) = (v.version.to_string(), base.join(format!("{STAGING}{}-{}", v.version, std::process::id())));
    let target = base.join(&name);
    let write = || -> std::io::Result<()> {
        let dir = |p: &Path| std::fs::DirBuilder::new().mode(0o750).recursive(true).create(p);
        std::fs::DirBuilder::new().mode(0o750).create(&staging)?;
        for (name, d) in &data {
            let p = staging.join(name);
            let parent = p.parent().unwrap_or(&staging);
            dir(parent)?;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&p)?;
            f.write_all(d)?;
            f.sync_all()?;
            crate::platform::sync_dir(parent)?;
        }
        crate::platform::sync_dir(&staging)?;
        crate::platform::failure::fault_point("rule_set_before_publish");
        // A directory of this version that failed its check (else the set would not be newer).
        match std::fs::remove_dir_all(&target) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        std::fs::rename(&staging, &target)?;
        crate::platform::sync_dir(base)
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(RuleSetError::Io(format!("{}: {e}", base.display())));
    }
    // The generation has its own copy of the rules: older downloads are not needed any more.
    for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
        if Version::parse(&e.file_name().to_string_lossy()).is_some_and(|o| o < v.version) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    Ok(Installed { version: v.version, path: target, signer: v.signer })
}
