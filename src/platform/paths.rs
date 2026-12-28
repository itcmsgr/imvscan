// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PathResolver: the single authority for system (FHS), user (XDG) and portable application paths, and the trust rules for application directories
// Implements: ADR-018, ADR-019
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — path-resolution implementation and tests
// Assisted-by: ChatGPT (OpenAI) — portability, FHS layout and path-mode design (HLD-AMD-001 §2)
// Assisted-by: Claude Code (Anthropic) — application path trust rules and their validation
// Assisted-by: Claude Code (Anthropic) — unmanaged-entry violation
// =============================================================================
//! PathResolver — the single authority for application paths.
//!
//! P1 implements resolution only (no configuration schema yet, P2).
//! * **System**: FHS (§2.1).
//! * **User**: XDG directories; chosen with `--user`, or automatically for a
//!   non-root user when `/etc/imvscan` does not exist.
//! * **Portable**: every path below one explicit root (`--root` or
//!   `IMVSCAN_ROOT`). Refused when running as root and the root is `/` or lies
//!   inside `/etc`, `/usr` or `/var/lib` (a portable root must not redirect
//!   writes into system locations).
//!
//! No path is ever taken from a configuration file.
//!
//! # Path trust
//!
//! When the effective uid is 0, [`Paths::resolve`] also checks every application
//! directory, in every mode, from `/` down to the directory itself, as far as it
//! exists ([`TRUST_RULES`], enforced by [`TrustPolicy::check`]). A refusal is a typed
//! [`PathError::Untrusted`] that names the offending component. The same checks run
//! again, descriptor by descriptor, whenever a directory is created
//! ([`crate::platform::ensure_dir`]), which never follows a symlink.

use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    System,
    User,
    Portable,
}

#[derive(Debug, Clone, Serialize)]
pub struct Paths {
    pub mode: Mode,
    /// Package-owned provider definitions (`/usr/share/imvscan/feeds`).
    pub share_feeds: PathBuf,
    /// Package-owned signature snapshots (`/usr/share/imvscan/signatures/<provider>`).
    pub share_signatures: PathBuf,
    /// Version of the package-owned signature snapshots (`/usr/share/imvscan/rule-set.json`).
    pub baseline_set: PathBuf,
    /// Signed rule set of the package imvscan-rules (`/usr/share/imvscan-rules`).
    pub share_rules: PathBuf,
    /// Administrator feed settings (`/etc/imvscan/feeds.d`).
    pub etc_feeds: PathBuf,
    /// Credential files, referenced by name only (`/etc/imvscan/secrets.d`).
    pub secrets: PathBuf,
    /// Administrator custom rules, provider `local` (`/etc/imvscan/rules.d`).
    pub rules_d: PathBuf,
    /// Accepted raw feed snapshots (`/var/lib/imvscan/feeds`).
    pub feeds_state: PathBuf,
    /// Downloaded signed rule sets (`/var/lib/imvscan/rule-sets/<version>`).
    pub rule_sets: PathBuf,
    /// Signature generations (`/var/lib/imvscan/signatures`).
    pub signatures: PathBuf,
    /// Lock files (`/run/imvscan/locks`).
    pub locks: PathBuf,
    /// Package-owned configuration defaults (`/usr/share/imvscan/defaults/imvscan.toml`).
    pub defaults_file: PathBuf,
    /// Administrator configuration (`/etc/imvscan/imvscan.toml`).
    pub config_file: PathBuf,
    /// Administrator configuration fragments (`/etc/imvscan/conf.d/*.toml`).
    pub conf_d: PathBuf,
    /// Operational state database directory (`/var/lib/imvscan/db`).
    pub db_dir: PathBuf,
    /// Persisted canonical reports (`/var/lib/imvscan/reports`).
    pub reports: PathBuf,
    /// Metrics snapshots (`/var/lib/imvscan/metrics`).
    pub metrics: PathBuf,
    /// Local integrity baselines (`/var/lib/imvscan/baselines`).
    pub baselines: PathBuf,
}

#[derive(Debug)]
pub enum PathError {
    /// The paths cannot be resolved (no `HOME`, no working directory, a system location
    /// as portable root for root, an I/O error while checking).
    Invalid(String),
    /// A directory on an application path fails the trust rules (running as root).
    Untrusted(UntrustedPath),
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathError::Invalid(s) => f.write_str(s),
            PathError::Untrusted(u) => std::fmt::Display::fmt(u, f),
        }
    }
}

/// The trust rules, as enforced by [`TrustPolicy::check`] and documented in the command
/// reference (generated from this text).
pub const TRUST_RULES: &str = "\
When imvscan runs with effective uid 0, every application directory (state, reports, metrics, signatures, \
feeds, locks and configuration directories, in system, user and portable mode) is checked from `/` down to \
the directory itself, as far as it exists, before any command runs. The command is refused, naming the \
offending path component, if any component on that chain: is a symbolic link (pass the resolved path \
instead); is not a directory; is owned by a user other than root; or is writable by group or others. A \
group- or world-writable directory with the sticky bit (such as `/tmp`) is accepted as an ancestor, but \
never as the application directory itself. A path containing `..` is refused. As any user, application \
directories are created one component at a time relative to the directory already opened, never through a \
symlink, and permissions are changed only on opened descriptors. A non-root user's own directories \
(including symlinks the user set up above the created part) are not subject to the ownership and mode \
rules.";

/// What may lie on an application path (see [`TRUST_RULES`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPolicy {
    /// Ownership and mode rules are enforced (the effective uid is 0). Symlinks and
    /// non-directories are refused on every component that is opened without following.
    pub enforce: bool,
    /// Accepted owners when enforced.
    pub trusted_uids: Vec<u32>,
}

impl TrustPolicy {
    /// The policy for this process: enforced when the effective uid is 0 (owners: root).
    pub fn for_process() -> Self {
        let euid = rustix::process::geteuid().as_raw();
        if euid == 0 { Self::enforced(&[0]) } else { Self::unenforced() }
    }

    /// Ownership and mode rules enforced, with `trusted_uids` as the accepted owners.
    pub fn enforced(trusted_uids: &[u32]) -> Self {
        TrustPolicy { enforce: true, trusted_uids: trusted_uids.to_vec() }
    }

    /// Only the no-symlink rule (non-root use).
    pub fn unenforced() -> Self {
        TrustPolicy { enforce: false, trusted_uids: Vec::new() }
    }

    /// Check one path component. `target`: it is the application directory itself
    /// (the sticky bit does not make a group- or world-writable target acceptable).
    pub fn check(&self, m: &ComponentMeta, target: bool) -> Result<(), Violation> {
        if m.file_type == rustix::fs::FileType::Symlink {
            return Err(Violation::Symlink);
        }
        if m.file_type != rustix::fs::FileType::Directory {
            return Err(Violation::NotDirectory);
        }
        if !self.enforce {
            return Ok(());
        }
        if !self.trusted_uids.contains(&m.uid) {
            return Err(Violation::ForeignOwner { uid: m.uid });
        }
        let sticky = m.mode & 0o1000 != 0;
        if m.mode & 0o022 != 0 && (target || !sticky) {
            return Err(Violation::WritableByOthers { mode: m.mode & 0o7777, sticky });
        }
        Ok(())
    }
}

/// The metadata of one path component that the trust rules look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentMeta {
    pub file_type: rustix::fs::FileType,
    pub uid: u32,
    /// Permission bits including set-id and sticky (`st_mode & 0o7777`).
    pub mode: u32,
}

impl ComponentMeta {
    pub fn from_stat(st: &rustix::fs::Stat) -> Self {
        ComponentMeta { file_type: rustix::fs::FileType::from_raw_mode(st.st_mode), uid: st.st_uid, mode: st.st_mode & 0o7777 }
    }
}

/// Why a path component is not trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    Symlink,
    NotDirectory,
    ForeignOwner {
        uid: u32,
    },
    WritableByOthers {
        mode: u32,
        sticky: bool,
    },
    /// The path contains a `..` component.
    ParentComponent,
    /// Below a managed directory, an entry iMVScan's own user did not create: owned by
    /// another user, or a regular file with more than one hard link. Its permissions are
    /// left unchanged.
    Unmanaged {
        uid: u32,
        links: u64,
    },
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Violation::Symlink => f.write_str("is a symbolic link (application directories are never used or created through a symlink)"),
            Violation::NotDirectory => f.write_str("is not a directory"),
            Violation::ForeignOwner { uid } => write!(f, "is owned by uid {uid}, not by root"),
            Violation::WritableByOthers { mode, sticky: true } => {
                write!(f, "is group- or world-writable (mode {mode:04o}); the sticky bit is accepted only above the application directory")
            }
            Violation::WritableByOthers { mode, sticky: false } => {
                write!(f, "is group- or world-writable without the sticky bit (mode {mode:04o})")
            }
            Violation::ParentComponent => f.write_str("contains a '..' component"),
            Violation::Unmanaged { uid, links } => {
                write!(f, "was not created by this user (owner uid {uid}, {links} hard link(s)); its permissions were left unchanged")
            }
        }
    }
}

/// A refused application path: the component (`/`-rooted prefix) and the rule it breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedPath {
    pub component: PathBuf,
    pub violation: Violation,
}

impl std::fmt::Display for UntrustedPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Debug formatting quotes the path and escapes control characters and invalid UTF-8.
        write!(f, "untrusted application path: {:?} {}", self.component, self.violation)
    }
}

fn under(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

impl Paths {
    pub fn db_file(&self) -> PathBuf {
        self.db_dir.join("state.sqlite")
    }

    fn fhs(root: &Path, mode: Mode) -> Paths {
        Paths {
            mode,
            share_feeds: under(root, "/usr/share/imvscan/feeds"),
            share_signatures: under(root, "/usr/share/imvscan/signatures"),
            baseline_set: under(root, "/usr/share/imvscan/rule-set.json"),
            share_rules: under(root, "/usr/share/imvscan-rules"),
            etc_feeds: under(root, "/etc/imvscan/feeds.d"),
            secrets: under(root, "/etc/imvscan/secrets.d"),
            rules_d: under(root, "/etc/imvscan/rules.d"),
            feeds_state: under(root, "/var/lib/imvscan/feeds"),
            rule_sets: under(root, "/var/lib/imvscan/rule-sets"),
            signatures: under(root, "/var/lib/imvscan/signatures"),
            locks: under(root, "/run/imvscan/locks"),
            defaults_file: under(root, "/usr/share/imvscan/defaults/imvscan.toml"),
            config_file: under(root, "/etc/imvscan/imvscan.toml"),
            conf_d: under(root, "/etc/imvscan/conf.d"),
            db_dir: under(root, "/var/lib/imvscan/db"),
            reports: under(root, "/var/lib/imvscan/reports"),
            metrics: under(root, "/var/lib/imvscan/metrics"),
            baselines: under(root, "/var/lib/imvscan/baselines"),
        }
    }

    /// Resolve paths. `root` = `--root`; falls back to `IMVSCAN_ROOT`.
    pub fn resolve(root: Option<&Path>, user: bool) -> Result<Paths, PathError> {
        let env_root = std::env::var_os("IMVSCAN_ROOT").map(PathBuf::from);
        let policy = TrustPolicy::for_process();
        let p = Self::resolve_unchecked(root, user, env_root, policy.enforce)?;
        if policy.enforce {
            p.verify(&policy)?;
        }
        Ok(p)
    }

    fn resolve_unchecked(root: Option<&Path>, user: bool, env_root: Option<PathBuf>, as_root: bool) -> Result<Paths, PathError> {
        if let Some(r) = root.map(Path::to_path_buf).or(env_root) {
            let abs = if r.is_absolute() { r } else { std::env::current_dir().map_err(|e| PathError::Invalid(e.to_string()))?.join(r) };
            // As root, a portable root is used exactly as given (lexically normalised); the
            // trust check then refuses any symlink on it. Other users get the resolved path.
            let canon = if as_root { abs.components().collect() } else { abs.canonicalize().unwrap_or(abs.clone()) };
            if as_root && (canon == Path::new("/") || ["/etc", "/usr", "/var/lib"].iter().any(|p| canon.starts_with(p))) {
                return Err(PathError::Invalid(format!("portable root {:?} is not allowed for root (system location)", canon)));
            }
            return Ok(Paths::fhs(&canon, Mode::Portable));
        }
        if user || (!as_root && !Path::new("/etc/imvscan").exists()) {
            let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| PathError::Invalid("HOME is not set".into()))?;
            let xdg = |var: &str, dflt: &str| {
                std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| home.join(dflt))
            };
            let config = xdg("XDG_CONFIG_HOME", ".config").join("imvscan");
            let state = xdg("XDG_STATE_HOME", ".local/state").join("imvscan");
            let runtime = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| state.join("run"))
                .join("imvscan");
            return Ok(Paths {
                mode: Mode::User,
                // Package-owned definitions are always read from the read-only package location.
                share_feeds: PathBuf::from("/usr/share/imvscan/feeds"),
                share_signatures: PathBuf::from("/usr/share/imvscan/signatures"),
                baseline_set: PathBuf::from("/usr/share/imvscan/rule-set.json"),
                share_rules: PathBuf::from("/usr/share/imvscan-rules"),
                etc_feeds: config.join("feeds.d"),
                secrets: config.join("secrets.d"),
                rules_d: config.join("rules.d"),
                feeds_state: state.join("feeds"),
                rule_sets: state.join("rule-sets"),
                signatures: state.join("signatures"),
                locks: runtime.join("locks"),
                defaults_file: PathBuf::from("/usr/share/imvscan/defaults/imvscan.toml"),
                config_file: config.join("imvscan.toml"),
                conf_d: config.join("conf.d"),
                db_dir: state.join("db"),
                reports: state.join("reports"),
                metrics: state.join("metrics"),
                baselines: state.join("baselines"),
            });
        }
        Ok(Paths::fhs(Path::new("/"), Mode::System))
    }

    /// Every application directory: the directory fields, and the directories that hold
    /// the file fields.
    pub fn app_dirs(&self) -> Vec<&Path> {
        let mut v: Vec<&Path> = vec![
            &self.share_feeds,
            &self.share_signatures,
            &self.share_rules,
            &self.etc_feeds,
            &self.secrets,
            &self.rules_d,
            &self.feeds_state,
            &self.rule_sets,
            &self.signatures,
            &self.locks,
            &self.conf_d,
            &self.db_dir,
            &self.reports,
            &self.metrics,
            &self.baselines,
        ];
        v.extend([&self.baseline_set, &self.defaults_file, &self.config_file].into_iter().filter_map(|f| f.parent()));
        v
    }

    /// Check every application directory against `policy`, from `/` down to the directory
    /// itself as far as it exists (what does not exist yet is checked when it is created).
    pub fn verify(&self, policy: &TrustPolicy) -> Result<(), PathError> {
        for d in self.app_dirs() {
            match super::verify_dir_chain(d, policy) {
                Ok(()) => {}
                Err(super::DirError::Untrusted(u)) => return Err(PathError::Untrusted(u)),
                Err(e) => return Err(PathError::Invalid(e.to_string())),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What decides when there is no option: a root from the variable, then the user, then the installation.
    #[test]
    fn the_place_without_an_option_is_that_of_the_user_or_the_installation() {
        let mode = |user, env: Option<&str>, as_root| Paths::resolve_unchecked(None, user, env.map(PathBuf::from), as_root).map(|p| p.mode);
        assert_eq!(mode(false, None, true).unwrap(), Mode::System);
        let expected = if Path::new("/etc/imvscan").exists() { Mode::System } else { Mode::User };
        assert_eq!(mode(false, None, false).unwrap(), expected);
        assert_eq!(mode(true, None, false).unwrap(), Mode::User);
        assert_eq!(mode(false, Some("/srv/x"), true).unwrap(), Mode::Portable);
        assert!(mode(false, Some("/"), true).is_err(), "as root, the system itself is no portable root");
    }
}
