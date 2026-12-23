// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Single Feed Registry, eligibility evaluation and the local-import staging handoff
// Implements: ADR-037, ADR-034, ADR-040, ADR-041, ADR-048
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — registry and handoff implementation and lifecycle tests
// Assisted-by: ChatGPT (OpenAI) — signature-provider, BYOL and staging-handoff design
// Assisted-by: Claude Code (Anthropic) — managed-directory mode changes and same-descriptor import copy
// =============================================================================
//! Single Feed Registry (ADR-037) and the local-import staging handoff (ADR-034).
//!
//! * Package-owned provider definitions: `<share_feeds>/<id>.toml`.
//! * Administrator settings: `<etc_feeds>/<id>.toml` (enablement, authorization
//!   record, credential *reference*).
//! * Technical compatibility (which declared formats iMVScan can execute) is
//!   reported separately from legal eligibility (enabled + authorization +
//!   local-compilation permission). No provider is eligible by default.
//! * P1 acquisition is `local-import` only: files placed by the administrator are
//!   copied into an immutable handoff snapshot with a digest manifest.
//! * Credentials are never read in P1; only their presence and file mode are checked.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::platform::paths::Paths;
use crate::signatures::Format;

/// Provider id reserved for administrator custom rules (`rules.d`).
pub const LOCAL: &str = "local";
/// Acquisition method of a provider whose snapshot is part of the package.
pub const BUNDLED: &str = "bundled";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDef {
    pub provider: ProviderInfo,
    pub acquisition: Acquisition,
    pub compatibility: Compatibility,
    pub policy: Policy,
    pub retention: Retention,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderInfo {
    pub id: String,
    pub name: String,
    /// official | community | commercial | free+commercial | local
    pub category: String,
    /// free | byol | free+byol
    pub license_model: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Acquisition {
    /// local-import (P1). Provider-mandated tools (e.g. freshclam) are recorded in `provider_tool`.
    pub method: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub credential_ref: Option<String>,
    #[serde(default)]
    pub provider_tool: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Compatibility {
    pub formats: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub authorization_required: bool,
    pub redistribution: bool,
    pub allow_local_compilation: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    pub expiry_policy: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminFeed {
    #[serde(default)]
    pub feed: AdminFeedSection,
    #[serde(default)]
    pub authorization: Option<Authorization>,
    #[serde(default)]
    pub exclusions: Option<ExclusionPolicy>,
}

/// Scope of this provider's `.ign/.ign2` exclusions (ADR-041). Default `provider`:
/// entries suppress only this provider's rules. `global` suppresses rules of every
/// provider; it is an explicit administrator decision, recorded in each generation
/// manifest together with every cross-provider suppression it caused (audit).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExclusionPolicy {
    pub scope: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminFeedSection {
    /// Absent: the package default (on only for a bundled free provider, see [`default_on`]).
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub credential_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    /// authorized | evaluation | pending | none
    pub status: String,
    /// Evidence reference (contract, e-mail, ticket id). Required for authorized/evaluation.
    #[serde(default)]
    pub reference: String,
    #[serde(default)]
    pub granted: Option<String>,
    /// YYYY-MM-DD, inclusive.
    #[serde(default)]
    pub expires: Option<String>,
    /// Provider permission to normalize/compile locally (recorded evidence).
    #[serde(default)]
    pub local_compilation: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderStatus {
    pub id: String,
    pub name: String,
    pub category: String,
    pub license_model: String,
    pub acquisition_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_tool: Option<String>,
    /// Technical compatibility: declared formats split by iMVScan support.
    pub formats_supported: Vec<String>,
    pub formats_deferred: Vec<String>,
    pub formats_unknown: Vec<String>,
    /// Legal/administrative eligibility, independent of technical support.
    pub enabled: bool,
    pub authorization_status: String,
    pub authorization_reference: String,
    pub local_compilation_permitted: bool,
    pub credential: String,
    /// Exclusion scope (`provider` default, `global` only by administrator policy).
    pub exclusion_scope: String,
    pub eligible: bool,
    pub blocked_by: Vec<String>,
}

#[derive(Debug)]
pub struct FeedError(pub String);
impl std::fmt::Display for FeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
fn err<T>(s: impl Into<String>) -> Result<T, FeedError> {
    Err(FeedError(s.into()))
}

/// Provider that is on without an administrator file: part of the package, free, and with a
/// licence that permits redistribution and needs no authorization. A definition of any other
/// provider that says `enabled = true` stays off.
fn default_on(d: &ProviderDef) -> bool {
    d.acquisition.enabled
        && d.acquisition.method == BUNDLED
        && d.provider.license_model == "free"
        && d.policy.redistribution
        && !d.policy.authorization_required
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn toml_files(dir: &Path) -> Result<Vec<PathBuf>, FeedError> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return err(format!("{}: {e}", dir.display())),
    };
    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect();
    v.sort();
    Ok(v)
}

fn read_toml<T: for<'de> Deserialize<'de>>(p: &Path) -> Result<T, FeedError> {
    // An administrator may link to a settings file kept elsewhere.
    let s = crate::platform::read_regular_text(p, false, 1 << 20).map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
    toml::from_str(&s).map_err(|e| FeedError(format!("{}: {}", p.display(), e.message())))
}

pub struct Registry {
    pub defs: BTreeMap<String, ProviderDef>,
    pub admin: BTreeMap<String, AdminFeed>,
}

impl Registry {
    pub fn load(paths: &Paths) -> Result<Registry, FeedError> {
        let mut defs = BTreeMap::new();
        for p in toml_files(&paths.share_feeds)? {
            let d: ProviderDef = read_toml(&p)?;
            let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
            if !valid_id(&d.provider.id) || d.provider.id != stem {
                return err(format!("{}: provider.id must equal the file name and match [a-z0-9_-]", p.display()));
            }
            if d.provider.id == LOCAL {
                return err(format!("{}: provider id '{LOCAL}' is reserved for rules.d", p.display()));
            }
            defs.insert(d.provider.id.clone(), d);
        }
        let mut admin = BTreeMap::new();
        for p in toml_files(&paths.etc_feeds)? {
            let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
            if !defs.contains_key(&stem) {
                return err(format!("{}: no provider definition '{stem}' in {}", p.display(), paths.share_feeds.display()));
            }
            let a: AdminFeed = read_toml(&p)?;
            if let Some(x) = &a.exclusions
                && !matches!(x.scope.as_str(), "provider" | "global")
            {
                return err(format!("{}: exclusions.scope must be provider|global", p.display()));
            }
            if let Some(au) = &a.authorization
                && !matches!(au.status.as_str(), "authorized" | "evaluation" | "pending" | "none")
            {
                return err(format!("{}: authorization.status must be authorized|evaluation|pending|none", p.display()));
            }
            admin.insert(stem, a);
        }
        Ok(Registry { defs, admin })
    }

    pub fn status(&self, paths: &Paths, today: &str) -> Vec<ProviderStatus> {
        self.defs.values().map(|d| self.one(d, paths, today)).collect()
    }

    pub fn get(&self, id: &str, paths: &Paths, today: &str) -> Option<ProviderStatus> {
        self.defs.get(id).map(|d| self.one(d, paths, today))
    }

    fn one(&self, d: &ProviderDef, paths: &Paths, today: &str) -> ProviderStatus {
        let a = self.admin.get(&d.provider.id).cloned().unwrap_or_default();
        let (mut sup, mut def, mut unk) = (Vec::new(), Vec::new(), Vec::new());
        for f in &d.compatibility.formats {
            match format_support(f) {
                Support::Native => sup.push(f.clone()),
                Support::Deferred => def.push(f.clone()),
                Support::Unknown => unk.push(f.clone()),
            }
        }
        let auth = a.authorization.clone();
        let auth_status = auth.as_ref().map(|x| x.status.clone()).unwrap_or_else(|| "none".into());
        let reference = auth.as_ref().map(|x| x.reference.clone()).unwrap_or_default();
        let expired = auth.as_ref().and_then(|x| x.expires.as_deref()).is_some_and(|e| e < today);
        let local_comp = d.policy.allow_local_compilation || auth.as_ref().is_some_and(|x| x.local_compilation && !x.reference.is_empty());
        let cred_ref = a.feed.credential_ref.clone().or(d.acquisition.credential_ref.clone());
        let credential = match &cred_ref {
            None => "not required".to_string(),
            Some(r) if !valid_id(r) => "invalid reference".to_string(),
            Some(r) => match crate::platform::open_path(&paths.secrets.join(r)) {
                Ok((_, st)) if st.st_mode & 0o077 != 0 => "present, permissions too open".to_string(),
                Ok(_) => "present".to_string(),
                Err(_) => "missing".to_string(),
            },
        };
        let mut blocked = Vec::new();
        let enabled = a.feed.enabled.unwrap_or_else(|| default_on(d));
        if !enabled {
            blocked.push("not enabled by administrator".to_string());
        }
        if d.policy.authorization_required {
            match auth_status.as_str() {
                "authorized" | "evaluation" if reference.is_empty() => blocked.push("authorization has no evidence reference".into()),
                "authorized" | "evaluation" if expired => blocked.push("authorization expired".into()),
                "authorized" | "evaluation" => {}
                s => blocked.push(format!("authorization status '{s}'")),
            }
        }
        if !local_comp {
            blocked.push("local compilation not permitted by recorded provider policy".into());
        }
        if sup.is_empty() {
            blocked.push("no declared format is supported natively".into());
        }
        ProviderStatus {
            id: d.provider.id.clone(),
            name: d.provider.name.clone(),
            category: d.provider.category.clone(),
            license_model: d.provider.license_model.clone(),
            acquisition_method: d.acquisition.method.clone(),
            provider_tool: d.acquisition.provider_tool.clone(),
            formats_supported: sup,
            formats_deferred: def,
            formats_unknown: unk,
            enabled,
            authorization_status: auth_status,
            authorization_reference: reference,
            local_compilation_permitted: local_comp,
            credential,
            exclusion_scope: a.exclusions.as_ref().map(|x| x.scope.clone()).unwrap_or_else(|| "provider".into()),
            eligible: blocked.is_empty(),
            blocked_by: blocked,
        }
    }
}

enum Support {
    Native,
    Deferred,
    Unknown,
}

/// Format names as used in provider definitions.
fn format_support(f: &str) -> Support {
    match f {
        "hdb" | "hsb" | "ndb" | "yara" | "lmd_md5" | "lmd_sha256" | "lmd_hex" | "ign" | "ign2" => Support::Native,
        "fp" | "sfp" | "ldb" | "mdb" | "msb" | "imp" | "pdb" | "gdb" | "wdb" | "cdb" | "idb" | "ftm" | "cbc" | "lmd_csig" | "cvd"
        | "cld" | "cud" | "hash_csv" => Support::Deferred,
        _ => Support::Unknown,
    }
}

// ───────────────────────── handoff snapshots ─────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFile {
    pub name: String,
    pub format: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub provider: String,
    pub id: String,
    pub imported_at: String,
    pub files: Vec<SnapshotFile>,
    #[serde(default)]
    pub skipped: Vec<String>,
}

pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// Size and SHA-256 of the regular file `p` (opened once, [`crate::platform::open_regular`]).
/// For a check only: a caller that also uses the content reads it from the descriptor it
/// hashed ([`copy_hashed`]), never by opening the path again.
pub fn sha256_file(p: &Path) -> std::io::Result<(u64, String)> {
    let mut f = crate::platform::open_regular(p, false)?;
    let mut h = Sha256::new();
    let n = std::io::copy(&mut f, &mut h)?;
    Ok((n, hex_digest(h)))
}

fn hex_digest(h: Sha256) -> String {
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Writes through to `out` and hashes exactly the bytes written.
struct HashingWriter<'a, W: Write> {
    out: &'a mut W,
    h: Sha256,
    n: u64,
}

impl<W: Write> Write for HashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let k = self.out.write(buf)?;
        self.h.update(&buf[..k]);
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Copy `inp` to `out` in one pass and return the size and SHA-256 of the bytes copied:
/// what is verified is exactly what was written, read from the one open descriptor.
pub fn copy_hashed(inp: &mut std::fs::File, out: &mut impl Write) -> std::io::Result<(u64, String)> {
    let mut w = HashingWriter { out, h: Sha256::new(), n: 0 };
    std::io::copy(inp, &mut w)?;
    let n = w.n;
    Ok((n, hex_digest(w.h)))
}

fn fsync_dir(p: &Path) -> std::io::Result<()> {
    crate::platform::sync_dir(p)
}

pub fn handoff_dir(paths: &Paths, provider: &str) -> PathBuf {
    paths.feeds_state.join(provider).join("handoff")
}

/// Id of a snapshot imported at `now` (RFC 3339 UTC, milliseconds) by process `pid`. The import
/// time is part of the id: a generation records the snapshot id of every source and with it
/// when that source was imported ([`snapshot_time`]).
fn snapshot_id(now: &str, pid: u32) -> String {
    format!("{}-{pid}", now.replace([':', '-', '.'], ""))
}

/// Import time recorded in a snapshot id (see `snapshot_id`), or `None` if the id has any other
/// form: the time is read, never guessed.
pub fn snapshot_time(id: &str) -> Option<String> {
    let (t, pid) = id.split_once('-')?;
    let b = t.as_bytes();
    let digits = |r: &[u8]| !r.is_empty() && r.iter().all(u8::is_ascii_digit);
    if b.len() != 19 || b[8] != b'T' || b[18] != b'Z' || !digits(&b[..8]) || !digits(&b[9..18]) || !digits(pid.as_bytes()) {
        return None;
    }
    Some(format!("{}-{}-{}T{}:{}:{}.{}Z", &t[..4], &t[4..6], &t[6..8], &t[9..11], &t[11..13], &t[13..15], &t[15..18]))
}

/// Import the signature files found directly in `src` as a new immutable snapshot.
pub fn import(paths: &Paths, provider: &str, src: &Path, now: &str) -> Result<SnapshotManifest, FeedError> {
    let base = paths.feeds_state.join(provider);
    let hand = handoff_dir(paths, provider);
    let hand_dir = crate::platform::ensure_app_dir(&hand, crate::platform::DIR_MODE, &crate::platform::paths::TrustPolicy::for_process())
        .map_err(|e| FeedError(e.to_string()))?;
    let id = snapshot_id(now, std::process::id());
    let staging = base.join(format!(".staging-{id}"));
    std::fs::create_dir(&staging).map_err(|e| FeedError(format!("{}: {e}", staging.display())))?;
    let result = (|| {
        // Regular files only, as listed (symlinks are not followed); the type is checked
        // again on the descriptor that is copied.
        let entries = crate::platform::regular_entries(src).map_err(|e| FeedError(format!("{}: {e}", src.display())))?;
        let mut files = Vec::new();
        let mut skipped = Vec::new();
        for p in entries {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let Some(fmt) = Format::detect(&p) else {
                skipped.push(name);
                continue;
            };
            let dst = staging.join(&name);
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o640)
                .open(&dst)
                .map_err(|e| FeedError(format!("{}: {e}", dst.display())))?;
            // One open (no symlink followed, regular file checked on the descriptor): the
            // digest recorded is that of the bytes copied from it.
            let mut inp = crate::platform::open_regular(&p, true).map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
            let (size, sha256) = copy_hashed(&mut inp, &mut out).map_err(|e| FeedError(format!("{}: {e}", p.display())))?;
            out.sync_all().map_err(|e| FeedError(e.to_string()))?;
            files.push(SnapshotFile { name, format: fmt.name().into(), size, sha256 });
        }
        if files.is_empty() {
            return err(format!("{}: no recognised signature files", src.display()));
        }
        let m = SnapshotManifest { provider: provider.into(), id: id.clone(), imported_at: now.into(), files, skipped };
        let mp = staging.join("manifest.json");
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&mp).map_err(|e| FeedError(e.to_string()))?;
        f.write_all(serde_json::to_string_pretty(&m).unwrap().as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| FeedError(e.to_string()))?;
        fsync_dir(&staging).map_err(|e| FeedError(e.to_string()))?;
        crate::platform::failure::fault_point("import_before_publish");
        let final_dir = hand.join(&id);
        std::fs::rename(&staging, &final_dir).map_err(|e| FeedError(e.to_string()))?;
        fsync_dir(&hand).map_err(|e| FeedError(e.to_string()))?;
        // Handoff: published snapshots are read-only (enforced by identity separation in P5):
        // the snapshot files and manifest 0440, the directory 0550, set on descriptors, only
        // on what this import created (anything else is refused and left unchanged).
        crate::platform::set_tree_mode(&hand_dir, std::ffi::OsStr::new(&id), 0o550, Some(0o440)).map_err(|e| FeedError(e.to_string()))?;
        Ok(m)
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result
}

/// Most recent published snapshot of `provider`, if any.
pub fn latest_snapshot(paths: &Paths, provider: &str) -> Result<Option<(PathBuf, SnapshotManifest)>, FeedError> {
    let hand = handoff_dir(paths, provider);
    let rd = match std::fs::read_dir(&hand) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return err(format!("{}: {e}", hand.display())),
    };
    let mut ids: Vec<String> =
        rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !n.starts_with('.')).collect();
    ids.sort();
    let Some(id) = ids.pop() else { return Ok(None) };
    let dir = hand.join(&id);
    let m = read_manifest(&dir)?;
    if m.provider != provider || m.id != id {
        return err(format!("{}: manifest does not match its location", dir.display()));
    }
    Ok(Some((dir, m)))
}

/// Snapshot of `provider` that is part of the package, if the provider is a bundled one.
pub fn bundled_snapshot(paths: &Paths, st: &ProviderStatus) -> Result<Option<(PathBuf, SnapshotManifest)>, FeedError> {
    let dir = paths.share_signatures.join(&st.id);
    if st.acquisition_method != BUNDLED {
        return Ok(None);
    }
    let Some(m) = manifest_if_present(&dir)? else { return Ok(None) };
    if m.provider != st.id || !m.id.starts_with("bundled-") {
        return err(format!("{}: manifest does not match its location", dir.display()));
    }
    Ok(Some((dir, m)))
}

/// Files listed by the manifests of the package's own snapshots.
pub fn bundled_files(paths: &Paths) -> Vec<SnapshotFile> {
    let Ok(rd) = std::fs::read_dir(&paths.share_signatures) else { return Vec::new() };
    rd.filter_map(|e| read_manifest(&e.ok()?.path()).ok()).flat_map(|m| m.files).collect()
}

/// The snapshot a compile uses: the package's own for a bundled provider (it changes only with
/// the package), otherwise the administrator's last import.
pub fn effective_snapshot(paths: &Paths, st: &ProviderStatus) -> Result<Option<(PathBuf, SnapshotManifest)>, FeedError> {
    if st.acquisition_method == BUNDLED { bundled_snapshot(paths, st) } else { latest_snapshot(paths, &st.id) }
}

fn read_manifest(dir: &Path) -> Result<SnapshotManifest, FeedError> {
    manifest_if_present(dir)?.ok_or_else(|| FeedError(format!("{}: no manifest.json", dir.display())))
}

/// `None`: there is no manifest. One that cannot be read is an error, never "absent".
fn manifest_if_present(dir: &Path) -> Result<Option<SnapshotManifest>, FeedError> {
    let p = dir.join("manifest.json");
    let bytes = match crate::platform::read_regular(&p, false, 64 << 20) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        r => r.map_err(|e| FeedError(format!("{}: {e}", p.display())))?,
    };
    serde_json::from_slice(&bytes).map(Some).map_err(|e| FeedError(format!("{}: {e}", p.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_import_time_is_read_back_from_a_snapshot_id_and_never_guessed() {
        let now = crate::platform::rfc3339_utc(std::time::SystemTime::now());
        assert_eq!(snapshot_time(&snapshot_id(&now, 4711)), Some(now));
        assert_eq!(snapshot_time("20261222T124310385Z-4711").as_deref(), Some("2026-12-22T12:43:10.385Z"));
        for other in ["", "-", "20261222T124310385Z", "20261222T124310385Z-", "20261222T124310Z-1", "2026122xT124310385Z-1", "main-83"] {
            assert_eq!(snapshot_time(other), None, "{other:?}");
        }
    }
}
