// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Versioned configuration schema with five-level precedence, per-value origin and strict validation
// Implements: ADR-020
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — configuration loader implementation and validation tests
// Assisted-by: ChatGPT (OpenAI) — configuration precedence and secrets-by-reference design (HLD-AMD-001 §3)
// =============================================================================
//! Configuration: one versioned schema, deterministic precedence, strict validation.
//! An unknown or wrong setting is an error, never ignored.
//!
//! Precedence: built-in defaults → package defaults (`/usr/share/imvscan/defaults/imvscan.toml`)
//! → administrator file (`/etc/imvscan/imvscan.toml`) → `conf.d/*.toml` (lexicographic)
//! → CLI arguments (only keys marked CLI-overridable). Every effective value records its
//! origin. Unknown keys, wrong types and out-of-range values are errors (exit 3).
//! Paths are never configurable here (PathResolver is the only path authority).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::governor::{CoordinationMode, Preset};
use crate::platform::paths::Paths;

pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Second name that an RPM upgrade from 0.1.0 gives the administrator's file until its last step
/// (IMV_CONFIG_KEEP in packaging/pkgtool.py; `make packaging-check` compares the two).
pub const KEPT_BY_UPGRADE: &str = ".imvscan.toml.kept-by-upgrade";

/// Effective configuration (all values present).
#[derive(Debug, Clone, Serialize)]
pub struct Config {
    pub scan: ScanCfg,
    pub state: StateCfg,
    pub limits: LimitsCfg,
    pub governor: GovernorCfg,
    pub update: UpdateCfg,
    pub metrics: MetricsCfg,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanCfg {
    pub workers: usize,
    /// The administrator set `workers`, also to the default value. Under `auto` it is then the most, not the start.
    #[serde(skip)]
    pub workers_chosen: bool,
    pub max_body_size: usize,
    pub yara_timeout_s: u64,
    pub cross_mounts: bool,
    /// Default scan roots when `scan` is given no paths (administrator-approved).
    pub roots: Vec<String>,
    pub incremental: bool,
    /// Sparse-file hole budget: hole zeros hashed per file <= base + factor x data bytes read.
    /// `unlimited` disables the budget.
    pub sparse_hole_base: ByteLimit,
    pub sparse_hole_factor: u64,
    /// Time limit of one scan in seconds, from its start (0 = none). A scan that reaches it
    /// stops and is INCOMPLETE.
    pub max_duration_s: u64,
}

/// A byte count, or `unlimited` (written as the string `"unlimited"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteLimit {
    Bytes(u64),
    Unlimited,
}

impl ByteLimit {
    /// The byte count, or None when unlimited.
    pub fn bytes(self) -> Option<u64> {
        match self {
            ByteLimit::Bytes(b) => Some(b),
            ByteLimit::Unlimited => None,
        }
    }
}

impl std::str::FromStr for ByteLimit {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        if s == "unlimited" {
            return Ok(ByteLimit::Unlimited);
        }
        s.parse::<u64>().map(ByteLimit::Bytes).map_err(|_| format!("'{s}' is neither a byte count nor 'unlimited'"))
    }
}

impl Serialize for ByteLimit {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ByteLimit::Bytes(b) => s.serialize_u64(*b),
            ByteLimit::Unlimited => s.serialize_str("unlimited"),
        }
    }
}

impl<'de> Deserialize<'de> for ByteLimit {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            N(u64),
            S(String),
        }
        match Raw::deserialize(d) {
            Ok(Raw::N(n)) => Ok(ByteLimit::Bytes(n)),
            Ok(Raw::S(s)) if s == "unlimited" => Ok(ByteLimit::Unlimited),
            _ => Err(serde::de::Error::custom("expected a non-negative byte count or \"unlimited\"")),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StateCfg {
    pub enabled: bool,
    /// Scan records and persisted reports older than this are removed (counters are kept).
    pub retention_days: u32,
    /// Upper bound on retained scan records / reports.
    pub max_reports: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct LimitsCfg {
    /// Activation refuses a generation whose measured load RSS exceeds this (0 = no limit).
    pub memory_budget_mib: u64,
    /// Whether scans on this host run side by side (`none`) or one at a time (`exclusive`).
    pub coordination: CoordinationMode,
    /// The administrator set `coordination`, also to the default value.
    #[serde(skip)]
    pub coordination_chosen: bool,
    /// Warn when less than this part of the file system of the state is free (0 = never).
    pub disk_warn_percent: u32,
    /// Below this part an import of signatures waits (0 = never). Scans and compiles that fit go on.
    pub disk_defer_percent: u32,
    /// Bounds of the two levels in MiB: at least this much, at most ten times as much ([`crate::platform::disk::Level`]).
    pub disk_warn_mib: u64,
    pub disk_defer_mib: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GovernorCfg {
    /// `manual`: a scan uses the given values. `auto`: it makes way for other programs.
    pub preset: Preset,
    /// Most MiB per second from the disks, under every preset; 0 = no limit.
    pub max_read_mib_per_second: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateCfg {
    /// Proxy of `imvscan-update`; empty: none. The scanner has no network code and ignores it.
    pub proxy: String,
    /// Most KiB per second that a download takes from the network, on average; 0 = no limit.
    pub max_download_kib_per_second: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsCfg {
    pub enabled: bool,
    pub prometheus: bool,
    pub json: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            scan: ScanCfg {
                workers: 2,
                workers_chosen: false,
                max_body_size: 8 * 1024 * 1024,
                yara_timeout_s: 30,
                cross_mounts: false,
                roots: Vec::new(),
                incremental: true,
                sparse_hole_base: ByteLimit::Bytes(crate::filesystem::reader::HoleBudget::DEFAULT_BASE),
                sparse_hole_factor: crate::filesystem::reader::HoleBudget::DEFAULT_FACTOR,
                max_duration_s: 0,
            },
            state: StateCfg { enabled: true, retention_days: 90, max_reports: 1000 },
            limits: LimitsCfg {
                memory_budget_mib: 0,
                coordination: CoordinationMode::default(),
                coordination_chosen: false,
                disk_warn_percent: 10,
                disk_defer_percent: 5,
                disk_warn_mib: 4096,
                disk_defer_mib: 2048,
            },
            governor: GovernorCfg::default(),
            update: UpdateCfg::default(),
            metrics: MetricsCfg { enabled: true, prometheus: true, json: true },
        }
    }
}

// ── one layer (every key optional, unknown keys rejected) ──

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layer {
    schema_version: Option<u32>,
    scan: Option<ScanLayer>,
    state: Option<StateLayer>,
    limits: Option<LimitsLayer>,
    governor: Option<GovernorLayer>,
    update: Option<UpdateLayer>,
    metrics: Option<MetricsLayer>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanLayer {
    workers: Option<usize>,
    max_body_size: Option<usize>,
    yara_timeout_s: Option<u64>,
    cross_mounts: Option<bool>,
    roots: Option<Vec<String>>,
    incremental: Option<bool>,
    sparse_hole_base: Option<ByteLimit>,
    sparse_hole_factor: Option<u64>,
    max_duration_s: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateLayer {
    enabled: Option<bool>,
    retention_days: Option<u32>,
    max_reports: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsLayer {
    memory_budget_mib: Option<u64>,
    coordination: Option<CoordinationMode>,
    disk_warn_percent: Option<u32>,
    disk_defer_percent: Option<u32>,
    disk_warn_mib: Option<u64>,
    disk_defer_mib: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GovernorLayer {
    preset: Option<String>,
    max_read_mib_per_second: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateLayer {
    proxy: Option<String>,
    max_download_kib_per_second: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetricsLayer {
    enabled: Option<bool>,
    prometheus: Option<bool>,
    json: Option<bool>,
}

/// CLI overrides (only CLI-overridable keys).
#[derive(Debug, Default, Clone)]
pub struct CliOverrides {
    pub workers: Option<usize>,
    pub max_body_size: Option<usize>,
    pub yara_timeout_s: Option<u64>,
    pub cross_mounts: Option<bool>,
    pub incremental: Option<bool>,
    pub sparse_hole_base: Option<ByteLimit>,
    pub sparse_hole_factor: Option<u64>,
    pub max_duration_s: Option<u64>,
}

#[derive(Debug)]
pub struct ConfigError(pub String);
impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Effective configuration with the origin of every value.
#[derive(Debug, Clone, Serialize)]
pub struct Loaded {
    pub schema_version: u32,
    pub config: Config,
    /// key (`section.name`) → origin (`default`, a file path, or `cli`).
    pub origin: BTreeMap<String, String>,
    pub files: Vec<String>,
    /// Ignored fragments (editor backups, package-manager leftovers) — reported, never silent.
    pub notices: Vec<String>,
    /// The administrator's settings are not in effect: more than a notice.
    pub warnings: Vec<String>,
}

/// The file kept by an interrupted package upgrade, when the administrator's file is missing.
fn kept_by_upgrade(config_file: &Path) -> Option<String> {
    let kept = config_file.with_file_name(KEPT_BY_UPGRADE);
    let missing = std::fs::symlink_metadata(config_file).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    (missing && std::fs::symlink_metadata(&kept).is_ok()).then(|| {
        let (k, c) = (kept.display(), config_file.display());
        let restore = crate::reporting::command("mv -n", &k.to_string(), "KEPT_FILE");
        let restore = crate::reporting::command(&restore, &c.to_string(), "SETTINGS_FILE");
        format!(
            "{c} is missing, so its settings are NOT in effect: an interrupted package upgrade left your configuration in {k}. Restore it with: {restore}"
        )
    })
}

fn is_backup(name: &str) -> bool {
    name.ends_with('~') || name.contains(".dpkg-") || name.ends_with(".rpmnew") || name.ends_with(".rpmsave") || name.starts_with('.')
}

/// Upper bound of `scan.sparse_hole_factor`.
const MAX_HOLE_FACTOR: u64 = 1_000_000;

/// Upper bound of `scan.max_duration_s` (seven days).
const MAX_DURATION_S: u64 = 7 * 24 * 3600;

fn range<T: PartialOrd + std::fmt::Display + Copy>(key: &str, v: T, lo: T, hi: T, src: &str) -> Result<T, ConfigError> {
    if v < lo || v > hi {
        return Err(ConfigError(format!("{src}: {key} = {v} is out of range [{lo}, {hi}]")));
    }
    Ok(v)
}

/// Where in the file, for a message: the line and the setting. Never its value, which can be a secret.
fn place(text: &str, at: Option<std::ops::Range<usize>>) -> String {
    let Some(before) = at.and_then(|r| text.get(..r.start)) else { return String::new() };
    let line = text.lines().nth(before.matches('\n').count()).unwrap_or_default();
    let bare = |k: &&str| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c));
    let name = line.split_once('=').map(|(k, _)| k.trim()).filter(bare).map(|k| format!(", {k}")).unwrap_or_default();
    format!(", line {}{name}", before.matches('\n').count() + 1)
}

impl Loaded {
    fn set<T>(&mut self, key: &str, slot: impl FnOnce(&mut Config) -> &mut T, v: Option<T>, src: &str) {
        if let Some(v) = v {
            *slot(&mut self.config) = v;
            self.origin.insert(key.into(), src.into());
        }
    }

    fn apply(&mut self, l: Layer, src: &str) -> Result<(), ConfigError> {
        if let Some(v) = l.schema_version
            && v != CONFIG_SCHEMA_VERSION
        {
            return Err(ConfigError(format!("{src}: schema_version {v} is not supported (expected {CONFIG_SCHEMA_VERSION})")));
        }
        if let Some(s) = l.scan {
            let w = s.workers.map(|v| range("scan.workers", v, 1, 256, src)).transpose()?;
            let mb = s.max_body_size.map(|v| range("scan.max_body_size", v, 1, 1 << 30, src)).transpose()?;
            let yt = s.yara_timeout_s.map(|v| range("scan.yara_timeout_s", v, 1, 3600, src)).transpose()?;
            let hf = s.sparse_hole_factor.map(|v| range("scan.sparse_hole_factor", v, 0, MAX_HOLE_FACTOR, src)).transpose()?;
            let md = s.max_duration_s.map(|v| range("scan.max_duration_s", v, 0, MAX_DURATION_S, src)).transpose()?;
            if let Some(r) = &s.roots
                && let Some(bad) = r.iter().find(|p| !Path::new(p).is_absolute())
            {
                return Err(ConfigError(format!("{src}: scan.roots entry '{bad}' must be an absolute path")));
            }
            self.config.scan.workers_chosen |= w.is_some();
            self.set("scan.workers", |c| &mut c.scan.workers, w, src);
            self.set("scan.max_body_size", |c| &mut c.scan.max_body_size, mb, src);
            self.set("scan.yara_timeout_s", |c| &mut c.scan.yara_timeout_s, yt, src);
            self.set("scan.cross_mounts", |c| &mut c.scan.cross_mounts, s.cross_mounts, src);
            self.set("scan.roots", |c| &mut c.scan.roots, s.roots, src);
            self.set("scan.incremental", |c| &mut c.scan.incremental, s.incremental, src);
            self.set("scan.sparse_hole_base", |c| &mut c.scan.sparse_hole_base, s.sparse_hole_base, src);
            self.set("scan.sparse_hole_factor", |c| &mut c.scan.sparse_hole_factor, hf, src);
            self.set("scan.max_duration_s", |c| &mut c.scan.max_duration_s, md, src);
        }
        if let Some(s) = l.state {
            let rd = s.retention_days.map(|v| range("state.retention_days", v, 1, 3650, src)).transpose()?;
            let mr = s.max_reports.map(|v| range("state.max_reports", v, 1, 1_000_000, src)).transpose()?;
            self.set("state.enabled", |c| &mut c.state.enabled, s.enabled, src);
            self.set("state.retention_days", |c| &mut c.state.retention_days, rd, src);
            self.set("state.max_reports", |c| &mut c.state.max_reports, mr, src);
        }
        if let Some(s) = l.limits {
            let m = s.memory_budget_mib.map(|v| range("limits.memory_budget_mib", v, 0, 1 << 20, src)).transpose()?;
            self.set("limits.memory_budget_mib", |c| &mut c.limits.memory_budget_mib, m, src);
            self.config.limits.coordination_chosen |= s.coordination.is_some();
            self.set("limits.coordination", |c| &mut c.limits.coordination, s.coordination, src);
            let dw = s.disk_warn_percent.map(|v| range("limits.disk_warn_percent", v, 0, 90, src)).transpose()?;
            let dd = s.disk_defer_percent.map(|v| range("limits.disk_defer_percent", v, 0, 90, src)).transpose()?;
            self.set("limits.disk_warn_percent", |c| &mut c.limits.disk_warn_percent, dw, src);
            self.set("limits.disk_defer_percent", |c| &mut c.limits.disk_defer_percent, dd, src);
            let wm = s.disk_warn_mib.map(|v| range("limits.disk_warn_mib", v, 0, 1 << 30, src)).transpose()?;
            let dm = s.disk_defer_mib.map(|v| range("limits.disk_defer_mib", v, 0, 1 << 30, src)).transpose()?;
            self.set("limits.disk_warn_mib", |c| &mut c.limits.disk_warn_mib, wm, src);
            self.set("limits.disk_defer_mib", |c| &mut c.limits.disk_defer_mib, dm, src);
        }
        if let Some(s) = l.governor {
            let usable = |p: &String| p.parse::<Preset>().ok().filter(|p| p.is_implemented());
            let p = s.preset.map(|p| usable(&p).ok_or(p)).transpose();
            let p = p.map_err(|p| ConfigError(format!("{src}: governor.preset '{p}' is not \"manual\" or \"auto\"")))?;
            self.set("governor.preset", |c| &mut c.governor.preset, p, src);
            let m = s.max_read_mib_per_second.map(|v| range("governor.max_read_mib_per_second", v, 0, 1 << 20, src)).transpose()?;
            self.set("governor.max_read_mib_per_second", |c| &mut c.governor.max_read_mib_per_second, m, src);
        }
        if let Some(s) = l.update {
            // Everybody may read this file, so a password has no place in it.
            let plain = |p: &str| p.strip_prefix("http://").is_some_and(|h| !h.is_empty() && !h.contains(['@', '/']) && h.contains(':'));
            if s.proxy.as_deref().is_some_and(|p| !p.is_empty() && !plain(p)) {
                return Err(ConfigError(format!("{src}: update.proxy must be http://HOST:PORT, without a user name or password")));
            }
            self.set("update.proxy", |c| &mut c.update.proxy, s.proxy, src);
            const RATE: &str = "update.max_download_kib_per_second";
            let m = s.max_download_kib_per_second.map(|v| range(RATE, v, 0, 1 << 30, src)).transpose()?;
            // Slower than this a provider ends the connection.
            if m.is_some_and(|v| (1..16).contains(&v)) {
                return Err(ConfigError(format!("{src}: {RATE} must be 0 (no limit) or at least 16")));
            }
            self.set(RATE, |c| &mut c.update.max_download_kib_per_second, m, src);
        }
        if let Some(s) = l.metrics {
            self.set("metrics.enabled", |c| &mut c.metrics.enabled, s.enabled, src);
            self.set("metrics.prometheus", |c| &mut c.metrics.prometheus, s.prometheus, src);
            self.set("metrics.json", |c| &mut c.metrics.json, s.json, src);
        }
        Ok(())
    }

    fn apply_file(&mut self, p: &Path) -> Result<(), ConfigError> {
        // A configuration file may be a link to one kept elsewhere.
        let s = match crate::platform::read_regular_text(p, false, 1 << 20) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(ConfigError(format!("{}: {e}", p.display()))),
        };
        let l: Layer = toml::from_str(&s).map_err(|e| ConfigError(format!("{}{}: {}", p.display(), place(&s, e.span()), e.message())))?;
        let src = p.display().to_string();
        self.apply(l, &src)?;
        self.files.push(src);
        Ok(())
    }

    /// Load the layered configuration, then apply CLI overrides.
    pub fn load(paths: &Paths, cli: &CliOverrides) -> Result<Loaded, ConfigError> {
        Self::load_inner(Some(paths), cli)
    }

    /// Built-in defaults plus CLI overrides only (development scans without resolvable paths).
    pub fn defaults_with(cli: &CliOverrides) -> Result<Loaded, ConfigError> {
        Self::load_inner(None, cli)
    }

    fn load_inner(paths: Option<&Paths>, cli: &CliOverrides) -> Result<Loaded, ConfigError> {
        let mut l = Loaded {
            schema_version: CONFIG_SCHEMA_VERSION,
            config: Config::default(),
            origin: BTreeMap::new(),
            files: Vec::new(),
            notices: Vec::new(),
            warnings: Vec::new(),
        };
        let d = serde_json::to_value(&l.config).expect("serialize defaults");
        for (sec, v) in d.as_object().unwrap() {
            for k in v.as_object().unwrap().keys() {
                l.origin.insert(format!("{sec}.{k}"), "default".into());
            }
        }
        let Some(paths) = paths else {
            return l.apply_cli(cli);
        };
        l.apply_file(&paths.defaults_file)?;
        l.apply_file(&paths.config_file)?;
        l.warnings.extend(kept_by_upgrade(&paths.config_file));
        let mut frags: Vec<PathBuf> = match std::fs::read_dir(&paths.conf_d) {
            Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(ConfigError(format!("{}: {e}", paths.conf_d.display()))),
        };
        frags.sort();
        for f in frags {
            let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if is_backup(&name) || !name.ends_with(".toml") {
                l.notices.push(format!("ignored configuration fragment {}", f.display()));
                continue;
            }
            l.apply_file(&f)?;
        }
        l.apply_cli(cli)
    }

    fn apply_cli(mut self, cli: &CliOverrides) -> Result<Loaded, ConfigError> {
        let l = &mut self;
        let w = cli.workers.map(|v| range("scan.workers", v, 1, 256, "cli")).transpose()?;
        let mb = cli.max_body_size.map(|v| range("scan.max_body_size", v, 1, 1 << 30, "cli")).transpose()?;
        let yt = cli.yara_timeout_s.map(|v| range("scan.yara_timeout_s", v, 1, 3600, "cli")).transpose()?;
        let hf = cli.sparse_hole_factor.map(|v| range("scan.sparse_hole_factor", v, 0, MAX_HOLE_FACTOR, "cli")).transpose()?;
        let md = cli.max_duration_s.map(|v| range("scan.max_duration_s", v, 0, MAX_DURATION_S, "cli")).transpose()?;
        l.config.scan.workers_chosen |= w.is_some();
        l.set("scan.workers", |c| &mut c.scan.workers, w, "cli");
        l.set("scan.max_body_size", |c| &mut c.scan.max_body_size, mb, "cli");
        l.set("scan.yara_timeout_s", |c| &mut c.scan.yara_timeout_s, yt, "cli");
        l.set("scan.cross_mounts", |c| &mut c.scan.cross_mounts, cli.cross_mounts, "cli");
        l.set("scan.incremental", |c| &mut c.scan.incremental, cli.incremental, "cli");
        l.set("scan.sparse_hole_base", |c| &mut c.scan.sparse_hole_base, cli.sparse_hole_base, "cli");
        l.set("scan.sparse_hole_factor", |c| &mut c.scan.sparse_hole_factor, hf, "cli");
        l.set("scan.max_duration_s", |c| &mut c.scan.max_duration_s, md, "cli");
        Ok(self)
    }
}

/// Machine-readable schema reference (source for generated configuration documentation).
pub fn schema() -> serde_json::Value {
    serde_json::json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "precedence": ["default", "package defaults file", "administrator file", "conf.d/*.toml (lexicographic)", "cli (marked keys only)"],
        "keys": [
            {"key": "scan.workers", "type": "integer (with governor.preset = \"auto\" the most workers; if it is not set, auto uses at most 8 and never more than there are CPUs)", "range": [1, 256], "default": 2, "cli": "--workers"},
            {"key": "scan.max_body_size", "type": "integer (bytes)", "range": [1, 1073741824], "default": 8388608, "cli": "--max-body-size"},
            {"key": "scan.yara_timeout_s", "type": "integer (seconds)", "range": [1, 3600], "default": 30, "cli": "--yara-timeout"},
            {"key": "scan.cross_mounts", "type": "bool", "default": false, "cli": "--cross-mounts"},
            {"key": "scan.roots", "type": "array of absolute paths", "default": [], "cli": null},
            {"key": "scan.incremental", "type": "bool", "default": true, "cli": "--no-cache (disables for one run)"},
            {"key": "scan.sparse_hole_base", "type": "integer (bytes) or \"unlimited\" (no hole budget)", "default": 1073741824, "cli": "--sparse-hole-base"},
            {"key": "scan.sparse_hole_factor", "type": "integer (hole bytes allowed per data byte read)", "range": [0, MAX_HOLE_FACTOR], "default": 4, "cli": "--sparse-hole-factor"},
            {"key": "scan.max_duration_s", "type": "integer (seconds, 0 = no limit)", "range": [0, MAX_DURATION_S], "default": 0, "cli": "--max-duration"},
            {"key": "state.enabled", "type": "bool", "default": true, "cli": null},
            {"key": "state.retention_days", "type": "integer (days)", "range": [1, 3650], "default": 90, "cli": null},
            {"key": "state.max_reports", "type": "integer", "range": [1, 1000000], "default": 1000, "cli": null},
            {"key": "limits.memory_budget_mib", "type": "integer (MiB, 0 = no limit)", "range": [0, 1048576], "default": 0, "cli": null},
            {"key": "limits.coordination", "type": "\"exclusive\" (one scan at a time) or \"none\" (scans run side by side)", "default": "exclusive", "cli": null},
            {"key": "limits.disk_warn_percent", "type": "integer (percent of the file system of the state that is free; below it a scan, compile or import warns; 0 = never)", "range": [0, 90], "default": 10, "cli": null},
            {"key": "limits.disk_defer_percent", "type": "integer (percent that is free; below it an import of signatures and a new baseline do not start; 0 = never)", "range": [0, 90], "default": 5, "cli": null},
            {"key": "limits.disk_warn_mib", "type": "integer (MiB; bounds of disk_warn_percent: at least this much, but not more than 20 % of the file system, and at most ten times this much; 0 = the percentage alone)", "range": [0, 1073741824], "default": 4096, "cli": null},
            {"key": "limits.disk_defer_mib", "type": "integer (MiB; bounds of disk_defer_percent: at least this much, but not more than 10 % of the file system, and at most ten times this much; 0 = the percentage alone)", "range": [0, 1073741824], "default": 2048, "cli": null},
            {"key": "governor.preset", "type": "\"manual\" (a scan runs with the given settings) or \"auto\" (a scan makes way for other programs)", "default": "manual", "cli": null},
            {"key": "governor.max_read_mib_per_second", "type": "integer (MiB that a scan may read from the disks per second, all workers together, with every preset; 0 = no limit)", "range": [0, 1048576], "default": 0, "cli": null},
            {"key": "update.proxy", "type": "address of an HTTP proxy for imvscan-update, http://HOST:PORT, or \"\" for none", "default": "", "cli": null},
            {"key": "update.max_download_kib_per_second", "type": "integer (KiB per second that a download of imvscan-update takes from the network, on average; 0 = no limit, else at least 16)", "range": [0, 1073741824], "default": 0, "cli": null},
            {"key": "metrics.enabled", "type": "bool", "default": true, "cli": null},
            {"key": "metrics.prometheus", "type": "bool", "default": true, "cli": null},
            {"key": "metrics.json", "type": "bool", "default": true, "cli": null},
        ]
    })
}
