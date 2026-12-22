// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Platform helpers: RFC 3339 time, self-measurement, process identity, atomic file publication, short advisory locks, symlink-free directory creation and descriptor-based mode changes
// Implements: ADR-036a
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="output"
//
// Assisted-by: Claude Code (Anthropic) — helper implementation and unit tests
// Assisted-by: Claude Code (Anthropic) — descriptor-relative directory creation, regular-file reopen and mode changes
// =============================================================================
//! Platform helpers: time formatting and self-measurement (no extra deps).

pub mod failure;
pub mod paths;

use std::time::{SystemTime, UNIX_EPOCH};

/// RFC 3339 UTC timestamp with millisecond precision.
pub fn rfc3339_utc(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, dd) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", y, m, dd, rem / 3600, (rem % 3600) / 60, rem % 60, d.subsec_millis())
}

/// Howard Hinnant's days-from-civil inverse.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Peak resident set size of this process (VmHWM), in bytes.
pub fn peak_rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// User + system CPU time of this process, in milliseconds.
pub fn cpu_time_ms() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/stat").ok()?;
    // Fields after the parenthesised comm; utime=14, stime=15 (1-based).
    let rest = &s[s.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks: u64 = f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?;
    let hz = rustix::param::clock_ticks_per_second();
    Some(ticks * 1000 / hz.max(1))
}

/// Cooperative cancellation request shared between a caller and a running job. The caller
/// sets it (the CLI does so from its SIGINT/SIGTERM handlers, through the shared atomic);
/// the job polls it and stops starting new work. 0 = not requested; any other value is the
/// caller's reason code (the CLI uses the signal number), recorded with the interruption.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// A token observing `flag`, which the caller sets to a non-zero reason code.
    pub fn from_shared(flag: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Self {
        CancelToken(flag)
    }

    /// Request cancellation with a non-zero `code` (0 is ignored).
    pub fn request(&self, code: usize) {
        if code != 0 {
            self.0.store(code, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The reason code if cancellation was requested.
    pub fn requested(&self) -> Option<usize> {
        match self.0.load(std::sync::atomic::Ordering::SeqCst) {
            0 => None,
            c => Some(c),
        }
    }
}

/// What the kernel reports about one process (`/proc/<pid>/stat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessStat {
    /// Scheduler state (field 3): `R`, `S`, `D`, `Z` (zombie), `X` (dead), ...
    pub state: char,
    /// Start time after system boot, in clock ticks (field 22). Together with the pid and the
    /// boot id it identifies one process: a reused pid has a different start time.
    pub start_ticks: u64,
}

impl ProcessStat {
    /// The process has exited (zombie or dead) and runs no more code.
    pub fn exited(&self) -> bool {
        matches!(self.state, 'Z' | 'X' | 'x')
    }
}

/// `/proc/<pid>/stat` of `pid`: `Ok(None)` if the kernel shows no such process.
pub fn process_stat(pid: u32) -> std::io::Result<Option<ProcessStat>> {
    let s = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    parse_process_stat(&s)
        .map(Some)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("/proc/{pid}/stat: unexpected format")))
}

/// Fields after the parenthesised comm (which may itself contain spaces and parentheses).
fn parse_process_stat(s: &str) -> Option<ProcessStat> {
    let rest = s.get(s.rfind(')')? + 1..)?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    // 1-based field n is f[n - 3]: state = 3, starttime = 22.
    let state = f.first()?.chars().next()?;
    let start_ticks = f.get(19)?.parse().ok()?;
    Some(ProcessStat { state, start_ticks })
}

/// Write `data` to `path` so that `path` is either absent/unchanged or complete
/// (temp file in the same directory, fsync, rename, directory fsync). Mode 0640.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    let name = path.file_name().ok_or_else(|| std::io::Error::other("output path has no file name"))?;
    let tmp = dir.join(format!(".{}.tmp-{}", name.to_string_lossy(), std::process::id()));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Blocking exclusive advisory lock on `path` (created 0640 if absent, never through a
/// symlink), held until the returned file is dropped. For short critical sections only
/// (metrics publication: compare-and-write of a few small files); never hold it across slow work.
pub fn lock_exclusive(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o640).custom_flags(NOFOLLOW_FLAG).open(path)?;
    rustix::fs::flock(f.as_fd(), rustix::fs::FlockOperation::LockExclusive)?;
    Ok(f)
}

/// `O_NOFOLLOW` for [`std::os::unix::fs::OpenOptionsExt::custom_flags`].
pub const NOFOLLOW_FLAG: i32 = rustix::fs::OFlags::NOFOLLOW.bits() as i32;

/// Mode of the intermediate directories [`ensure_dir`] creates (before the umask).
pub const DIR_MODE: u32 = 0o755;

/// An application directory that cannot be used or created.
#[derive(Debug)]
pub enum DirError {
    /// A component breaks the trust rules ([`paths::TrustPolicy`]).
    Untrusted(paths::UntrustedPath),
    /// An I/O error at `path`.
    Io { path: std::path::PathBuf, source: std::io::Error },
}

impl std::fmt::Display for DirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DirError::Untrusted(u) => std::fmt::Display::fmt(u, f),
            DirError::Io { path, source } => write!(f, "{:?}: {source}", path),
        }
    }
}

impl std::error::Error for DirError {}

impl From<DirError> for std::io::Error {
    fn from(e: DirError) -> Self {
        let kind = match &e {
            DirError::Untrusted(_) => std::io::ErrorKind::PermissionDenied,
            DirError::Io { source, .. } => source.kind(),
        };
        std::io::Error::new(kind, e.to_string())
    }
}

fn dir_io(path: &std::path::Path, e: impl Into<std::io::Error>) -> DirError {
    DirError::Io { path: path.to_path_buf(), source: e.into() }
}

/// Open one component below `dir` without following a symlink (`O_PATH`: no read access,
/// no side effect on any file type) and check it against `policy`.
fn open_component(
    dir: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
    shown: &std::path::Path,
    policy: &paths::TrustPolicy,
    target: bool,
) -> Result<Option<std::os::fd::OwnedFd>, DirError> {
    use rustix::fs::{Mode, OFlags};
    let fd = match rustix::fs::openat(dir, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(dir_io(shown, e)),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| dir_io(shown, e))?;
    policy
        .check(&paths::ComponentMeta::from_stat(&st), target)
        .map_err(|violation| DirError::Untrusted(paths::UntrustedPath { component: shown.to_path_buf(), violation }))?;
    Ok(Some(fd))
}

/// The normal components of the absolute path `path` (`..` is refused).
fn components(path: &std::path::Path) -> Result<Vec<&std::ffi::OsStr>, DirError> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err(dir_io(path, std::io::Error::new(std::io::ErrorKind::InvalidInput, "application path is not absolute")));
    }
    let mut v = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(n) => v.push(n),
            Component::ParentDir => {
                return Err(DirError::Untrusted(paths::UntrustedPath {
                    component: path.to_path_buf(),
                    violation: paths::Violation::ParentComponent,
                }));
            }
            _ => {}
        }
    }
    Ok(v)
}

/// Walk `path` component by component, each opened relative to the descriptor of its
/// parent without following symlinks and checked against `policy`; missing components
/// are created (`mkdirat`, `DIR_MODE`, the last one `target_mode`) when `create` is set,
/// otherwise the walk ends there. Enforced: the walk starts at `/`. Not enforced (a
/// non-root user's own directories): it starts at the deepest existing ancestor,
/// resolved normally, and only what lies below it is walked without following.
/// Returns the `O_PATH` descriptor of `path`, or `None` if it does not exist (`create` unset).
fn walk_dir(path: &std::path::Path, policy: &paths::TrustPolicy, create: Option<u32>) -> Result<Option<std::os::fd::OwnedFd>, DirError> {
    use rustix::fs::{Mode, OFlags};
    let comps = components(path)?;
    let open_dir = |p: &std::path::Path| rustix::fs::open(p, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty());
    let mut shown = std::path::PathBuf::from("/");
    let (mut cur, start) = if policy.enforce {
        let root = open_dir(&shown).map_err(|e| dir_io(&shown, e))?;
        let st = rustix::fs::fstat(&root).map_err(|e| dir_io(&shown, e))?;
        policy
            .check(&paths::ComponentMeta::from_stat(&st), comps.is_empty())
            .map_err(|violation| DirError::Untrusted(paths::UntrustedPath { component: shown.clone(), violation }))?;
        (root, 0)
    } else {
        let mut found = None;
        for k in (0..=comps.len()).rev() {
            let p: std::path::PathBuf = std::iter::once(std::ffi::OsStr::new("/")).chain(comps[..k].iter().copied()).collect();
            match open_dir(&p) {
                Ok(fd) => {
                    found = Some((fd, k, p));
                    break;
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(e) => return Err(dir_io(&p, e)),
            }
        }
        let Some((fd, k, p)) = found else { return Err(dir_io(path, rustix::io::Errno::NOENT)) };
        shown = p;
        (fd, k)
    };
    for (i, name) in comps.iter().enumerate().skip(start) {
        shown.push(name);
        let target = i + 1 == comps.len();
        let next = match open_component(&cur, name, &shown, policy, target)? {
            Some(fd) => fd,
            None => {
                let Some(target_mode) = create else { return Ok(None) };
                let mode = if target { target_mode } else { DIR_MODE };
                match rustix::fs::mkdirat(&cur, *name, Mode::from_raw_mode(mode)) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(dir_io(&shown, e)),
                }
                open_component(&cur, name, &shown, policy, target)?.ok_or_else(|| dir_io(&shown, rustix::io::Errno::NOENT))?
            }
        };
        cur = next;
    }
    Ok(Some(cur))
}

/// Check the existing part of the directory chain of `path` against `policy` (nothing is
/// created or changed). What does not exist yet is checked when [`ensure_dir`] creates it.
pub fn verify_dir_chain(path: &std::path::Path, policy: &paths::TrustPolicy) -> Result<(), DirError> {
    walk_dir(path, policy, None).map(drop)
}

/// Create the application directory `path` and any missing parent, one component at a
/// time relative to the descriptor of the directory already opened and checked, never
/// following a symlink (a component replaced by a symlink meanwhile is refused, so nothing
/// is created outside the tree). Intermediate directories get [`DIR_MODE`], a new `path`
/// itself `mode` (both reduced by the umask). Returns `path` opened read-only, for
/// `fchmod`/`fsync` on the descriptor.
pub fn ensure_dir(path: &std::path::Path, mode: u32, policy: &paths::TrustPolicy) -> Result<std::os::fd::OwnedFd, DirError> {
    use rustix::fs::{Mode, OFlags};
    let fd = walk_dir(path, policy, Some(mode))?.ok_or_else(|| dir_io(path, rustix::io::Errno::NOENT))?;
    // "." relative to the O_PATH descriptor is the same directory: no path is resolved again.
    rustix::fs::openat(&fd, ".", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(|e| dir_io(path, e))
}

/// Why a file was not reopened for reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReopenError {
    /// `/proc/self/fd` is unavailable (procfs not mounted): nothing was opened.
    NoProc(rustix::io::Errno),
    /// The reopen failed (for example `EACCES`).
    Open(rustix::io::Errno),
    /// The reopened descriptor is not the inode of the `O_PATH` descriptor.
    Mismatch,
}

/// Reopen the `O_PATH` descriptor `opath`, which the caller has already checked to be a
/// regular file, for reading through its `/proc/self/fd` entry. The kernel resolves that
/// entry to the very inode of `opath`, so a file renamed, replaced or swapped meanwhile
/// (for example by a FIFO or a device node) can never be opened instead; the result is
/// still checked to be that inode. Without `/proc` the file is not opened at all
/// ([`ReopenError::NoProc`]). `flags` are added to `O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY`.
pub fn reopen_regular(opath: &std::os::fd::OwnedFd, flags: rustix::fs::OFlags) -> Result<std::os::fd::OwnedFd, ReopenError> {
    reopen_regular_via(opath, "/proc/self/fd", flags)
}

/// [`reopen_regular`] through the descriptor directory `proc_fd` (normally `/proc/self/fd`).
pub fn reopen_regular_via(
    opath: &std::os::fd::OwnedFd,
    proc_fd: &str,
    flags: rustix::fs::OFlags,
) -> Result<std::os::fd::OwnedFd, ReopenError> {
    use rustix::fs::{Mode, OFlags};
    use std::os::fd::AsRawFd;
    let link = format!("{proc_fd}/{}", opath.as_raw_fd());
    let base = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY | flags;
    let fd = match rustix::fs::open(link.as_str(), base, Mode::empty()) {
        Ok(fd) => fd,
        Err(e @ (rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR)) => return Err(ReopenError::NoProc(e)),
        Err(e) => return Err(ReopenError::Open(e)),
    };
    let same = |a: &rustix::fs::Stat, b: &rustix::fs::Stat| a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    match (rustix::fs::fstat(opath), rustix::fs::fstat(&fd)) {
        (Ok(a), Ok(b)) if same(&a, &b) => Ok(fd),
        _ => Err(ReopenError::Mismatch),
    }
}

/// Set `dir_mode` on the directory `path` and on every directory below it, and
/// `file_mode` (if any) on every regular file below it. Nothing is followed: each entry
/// is opened `O_PATH | O_NOFOLLOW` relative to its directory and changed with `fchmod` on
/// its own descriptor; symlinks and other file types are left alone. Best effort: an
/// entry that cannot be opened or changed is skipped.
pub fn set_tree_mode(path: &std::path::Path, dir_mode: u32, file_mode: Option<u32>) {
    use rustix::fs::{Mode, OFlags};
    let Ok(dir) = rustix::fs::open(path, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) else {
        return;
    };
    set_tree_mode_at(dir, dir_mode, file_mode, 0);
}

fn set_tree_mode_at(dir: std::os::fd::OwnedFd, dir_mode: u32, file_mode: Option<u32>, depth: usize) {
    use rustix::fs::{FileType, Mode, OFlags};
    // Application trees are shallow; the bound only guards against a pathological tree.
    if depth < 64
        && let Ok(rd) = rustix::fs::Dir::read_from(&dir)
    {
        for ent in rd.flatten() {
            let name = ent.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            let Ok(fd) = rustix::fs::openat(&dir, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) else {
                continue;
            };
            match rustix::fs::fstat(&fd).map(|st| FileType::from_raw_mode(st.st_mode)) {
                Ok(FileType::Directory) => {
                    if let Ok(sub) = rustix::fs::openat(&fd, ".", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()) {
                        set_tree_mode_at(sub, dir_mode, file_mode, depth + 1);
                    }
                }
                Ok(FileType::RegularFile) => {
                    if let Some(m) = file_mode
                        && let Ok(f) = reopen_regular(&fd, OFlags::empty())
                    {
                        let _ = rustix::fs::fchmod(&f, Mode::from_raw_mode(m));
                    }
                }
                _ => {}
            }
        }
    }
    let _ = rustix::fs::fchmod(&dir, Mode::from_raw_mode(dir_mode));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_796_472_000_123); // 2026-12-05T12:00:00.123Z
        assert_eq!(rfc3339_utc(t), "2026-12-05T12:00:00.123Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(rfc3339_utc(leap), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn set_tree_mode_changes_descriptors_and_never_follows_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!("imvscan-treemode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (tree, outside) = (base.join("tree"), base.join("outside"));
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(tree.join("sub/f"), b"x").unwrap();
        std::fs::write(outside.join("secret"), b"x").unwrap();
        std::fs::set_permissions(outside.join("secret"), std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(outside.join("secret"), tree.join("link-file")).unwrap();
        symlink(&outside, tree.join("link-dir")).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        set_tree_mode(&tree, 0o550, Some(0o440));
        assert_eq!((mode(&tree), mode(&tree.join("sub")), mode(&tree.join("sub/f"))), (0o550, 0o550, 0o440));
        assert_eq!(mode(&outside.join("secret")), 0o600, "followed a symlink to a file");
        assert_ne!(mode(&outside), 0o550, "followed a symlink to a directory");
        set_tree_mode(&tree, 0o750, None);
        assert_eq!((mode(&tree), mode(&tree.join("sub")), mode(&tree.join("sub/f"))), (0o750, 0o750, 0o440));
        // A symlink given as the tree itself is not followed either.
        set_tree_mode(&tree.join("link-dir"), 0o500, None);
        assert_ne!(mode(&outside), 0o500);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn process_stat_parses_start_time_and_hostile_comm() {
        // A comm with spaces and parentheses must not shift the fields.
        let s = "4242 (im ) (vscan) S 1 4242 4242 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 987654 1000 10 18446744073709551615";
        assert_eq!(parse_process_stat(s), Some(ProcessStat { state: 'S', start_ticks: 987_654 }));
        assert_eq!(parse_process_stat("1 (x) Z 0"), None, "truncated");
        let me = process_stat(std::process::id()).unwrap().unwrap();
        assert!(!me.exited());
        assert_eq!(process_stat(std::process::id()).unwrap().unwrap().start_ticks, me.start_ticks, "stable for one process");
    }
}
