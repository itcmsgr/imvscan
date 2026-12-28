// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Platform helpers: RFC 3339 time, self-measurement, bounded kernel-file reads, process identity, atomic file publication, short advisory locks, symlink-free directory creation and descriptor-based mode changes
// Implements: ADR-036a, ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="output"
//
// Assisted-by: Claude Code (Anthropic) — helper implementation and unit tests
// Assisted-by: Claude Code (Anthropic) — descriptor-relative directory creation, regular-file reopen and mode changes
// Assisted-by: Claude Code (Anthropic) — typed stop reasons on the cancellation token
// Assisted-by: Claude Code (Anthropic) — bounded kernel-file reader and resource probe modules
// Assisted-by: Claude Code (Anthropic) — panic-free stat parsing, created-only mode changes and descriptor-checked regular-file opens
// =============================================================================
//! Platform helpers: time formatting and self-measurement (no extra deps).
//!
//! The resource probes and the self-measurement helpers read kernel files through
//! [`read_bounded`], with a byte cap, so a reader never allocates in proportion to what the
//! kernel (or a fixture) returns. The resource probes (`psi`, `cgroup`, `cpus`, `meminfo`,
//! `diskstats`, `mountstats`, `topology`) are read-only and need no privilege; they report
//! state and make no decisions. Each value they report carries its state
//! ([`reading::Reading`]).

pub mod cgroup;
pub mod cpus;
pub mod disk;
pub mod diskstats;
pub mod failure;
pub mod meminfo;
pub mod mountstats;
pub mod paths;
pub mod psi;
pub mod reading;
pub mod topology;

use std::time::{SystemTime, UNIX_EPOCH};

/// Now by the clock of the system, in nanoseconds since 1970: the clock that the kernel also uses for the times of files.
pub fn wall_ns() -> i128 {
    let since = |a: SystemTime, b: SystemTime| a.duration_since(b).map(|d| d.as_nanos() as i128);
    let now = SystemTime::now();
    let ns = since(now, UNIX_EPOCH).or_else(|_| since(UNIX_EPOCH, now).map(|n| -n)).unwrap_or(0);
    ns + i128::from(failure::test_clock_ahead()) * 1_000_000_000
}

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

/// Byte cap for small per-process `/proc` files (`status`, `stat`, `io`; real size < 2 KiB).
pub const PROC_SMALL_CAP: usize = 64 * 1024;

/// Read a kernel file of at most `cap` bytes, as UTF-8. A larger file is refused
/// (`InvalidData`), never truncated: a probe treats it as unavailable rather than parse a
/// partial view. At most `cap + 1` bytes are read and the buffer never grows beyond that.
pub fn read_bounded(path: &std::path::Path, cap: usize) -> std::io::Result<String> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::with_capacity(cap.min(4096));
    f.take(cap as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > cap {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "kernel file larger than the read cap"));
    }
    String::from_utf8(buf).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "kernel file is not UTF-8"))
}

/// Byte cap of the kernel's lock table (about 60 bytes per lock, all processes of the host).
const LOCK_TABLE_CAP: usize = 4 * 1024 * 1024;

/// The kernel's lock table (`/proc/locks`). A larger table is refused, never read in part.
pub fn lock_table() -> std::io::Result<String> {
    read_bounded(std::path::Path::new("/proc/locks"), LOCK_TABLE_CAP)
}

/// Whether any process holds a lock of the file at `path` now, from the kernel's lock table: passive, no lock is taken
/// (taking one, even shared, could make another program fail). `Ok(false)` when the file does not exist.
pub fn lock_held(path: &std::path::Path) -> std::io::Result<bool> {
    let md = match open_path_nofollow(path) {
        Ok((_, st)) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    // glibc's encoding of dev_t.
    let dev = md.st_dev;
    let (major, minor) = (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff), (dev & 0xff) | ((dev >> 12) & !0xff));
    let table = lock_table()?;
    Ok(table.lines().any(|l| l.split_whitespace().any(|t| lock_entry_is(t, major, minor, md.st_ino))))
}

/// `MAJOR:MINOR:INODE` of a `/proc/locks` line (major and minor in hex).
pub(crate) fn lock_entry_is(token: &str, major: u64, minor: u64, ino: u64) -> bool {
    let mut it = token.split(':');
    let (Some(a), Some(b), Some(c), None) = (it.next(), it.next(), it.next(), it.next()) else { return false };
    u64::from_str_radix(a, 16).ok() == Some(major) && u64::from_str_radix(b, 16).ok() == Some(minor) && c.parse::<u64>().ok() == Some(ino)
}

/// Peak resident set size of this process (VmHWM), in bytes.
pub fn peak_rss_bytes() -> Option<u64> {
    parse_peak_rss(&read_bounded(std::path::Path::new("/proc/self/status"), PROC_SMALL_CAP).ok()?)
}

/// Resident set size of this process now (VmRSS), in bytes.
pub fn rss_bytes() -> Option<u64> {
    rss_of(std::path::Path::new("/proc"))
}

/// [`rss_bytes`] with another place for `/proc`.
pub fn rss_of(proc_root: &std::path::Path) -> Option<u64> {
    parse_status_kb(&read_bounded(&proc_root.join("self/status"), PROC_SMALL_CAP).ok()?, "VmRSS:")
}

fn parse_peak_rss(s: &str) -> Option<u64> {
    parse_status_kb(s, "VmHWM:")
}

/// A size in a `/proc/<pid>/status` text, in bytes (`None` if absent, malformed or overflowing).
fn parse_status_kb(s: &str, field: &str) -> Option<u64> {
    let line = s.lines().find(|l| l.starts_with(field))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kb.checked_mul(1024)
}

/// User + system CPU time of this process, in clock ticks.
pub fn cpu_ticks(proc_root: &std::path::Path) -> Option<u64> {
    parse_cpu_ticks(&read_bounded(&proc_root.join("self/stat"), PROC_SMALL_CAP).ok()?)
}

/// User + system CPU time of this process, in milliseconds.
pub fn cpu_time_ms() -> Option<u64> {
    let ticks = cpu_ticks(std::path::Path::new("/proc"))?;
    let hz = rustix::param::clock_ticks_per_second();
    Some(ticks.checked_mul(1000)? / hz.max(1))
}

/// CPU nice value of the calling thread (-20 to 19).
pub fn nice() -> Option<i32> {
    rustix::process::getpriority_process(None).ok()
}

/// Lower the CPU priority of the calling thread to `nice`; never raises it. Threads that it starts later inherit the value, so a
/// job calls this before it starts any. Without an own I/O priority the kernel derives that from the nice value too.
pub fn yield_to_others(nice: i32) {
    if self::nice().is_some_and(|now| now < nice) {
        // Lowering needs no right. If it fails all the same, the job runs as it was started, and the report has the real value.
        let _ = rustix::process::setpriority_process(None, nice);
    }
}

/// CPU time of the calling thread. `None` if the kernel gives no usable value.
pub fn thread_cpu_time() -> Option<std::time::Duration> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    Some(std::time::Duration::new(u64::try_from(t.tv_sec).ok()?, u32::try_from(t.tv_nsec).ok().filter(|n| *n < 1_000_000_000)?))
}

/// The fields of a `/proc/<pid>/stat` text after the parenthesised comm (which may itself
/// contain spaces and parentheses): `f[n - 3]` is the 1-based field `n`. Kernel text is
/// untrusted input: the remainder is taken with `str::get`, never by slicing at an offset
/// computed from the delimiter, so a truncated or hostile text gives `None`, never a panic.
fn stat_fields_after_comm(s: &str) -> Option<Vec<&str>> {
    Some(s.get(s.rfind(')')? + 1..)?.split_whitespace().collect())
}

/// utime + stime (fields 14 and 15) of a `/proc/<pid>/stat` text, in clock ticks.
fn parse_cpu_ticks(s: &str) -> Option<u64> {
    let f = stat_fields_after_comm(s)?;
    f.get(11)?.parse::<u64>().ok()?.checked_add(f.get(12)?.parse::<u64>().ok()?)
}

/// Cooperative cancellation request shared between a caller and a running job. The caller
/// sets it (the CLI does so from its SIGINT/SIGTERM handlers, through the shared atomic);
/// the job polls it and stops starting new work. 0 = not requested; any other value is the
/// caller's reason code (the CLI uses the signal number), recorded with the interruption.
///
/// This is the job's one stop path. The resource governor stops a job through the same
/// token with a typed [`StopReason`] ([`CancelToken::request_stop`]); readers, the walker,
/// workers and adapters observe only this token.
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

    /// Request a typed stop. Unlike [`CancelToken::request`] it never replaces a stop that
    /// was already requested: the first reason is the one recorded. Returns whether this
    /// call recorded `reason`. (A signal handler stores its number directly and always
    /// wins: an operator's signal is never hidden by a governor stop.)
    pub fn request_stop(&self, reason: StopReason) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.0.compare_exchange(0, reason.code(), SeqCst, SeqCst).is_ok()
    }

    /// The reason code if cancellation was requested.
    pub fn requested(&self) -> Option<usize> {
        match self.0.load(std::sync::atomic::Ordering::SeqCst) {
            0 => None,
            c => Some(c),
        }
    }

    /// The typed reason if a stop was requested.
    pub fn stop_reason(&self) -> Option<StopReason> {
        self.requested().map(StopReason::from_code)
    }
}

/// Why a job was stopped. Encoded in the [`CancelToken`] code so that one atomic carries
/// every stop: codes below [`StopReason::GOVERNOR_BASE`] are the caller's own codes
/// (signal numbers from the CLI); governor stops use the codes above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopReason {
    /// The caller's cancellation: a signal number (CLI) or any other caller code
    /// below [`StopReason::GOVERNOR_BASE`].
    Caller(usize),
    /// The job's absolute elapsed-time deadline passed.
    Deadline,
    /// Own memory reached the abort threshold of the effective limit under full memory pressure.
    MemoryAbort,
    /// A pause lasted longer than the pause bound, or pauses took too large a share of the job.
    PauseBound,
    /// Free disk space or inodes fell below the in-run floor.
    DiskFloor,
}

impl StopReason {
    /// First code reserved for governor stops (caller codes stay below it).
    pub const GOVERNOR_BASE: usize = 0x1_0000;

    /// The token code of this reason.
    pub fn code(self) -> usize {
        match self {
            StopReason::Caller(c) => c,
            StopReason::Deadline => Self::GOVERNOR_BASE + 1,
            StopReason::MemoryAbort => Self::GOVERNOR_BASE + 2,
            StopReason::PauseBound => Self::GOVERNOR_BASE + 3,
            StopReason::DiskFloor => Self::GOVERNOR_BASE + 4,
        }
    }

    /// The reason of a token code (unknown codes are the caller's).
    pub fn from_code(code: usize) -> Self {
        match code.checked_sub(Self::GOVERNOR_BASE) {
            Some(1) => StopReason::Deadline,
            Some(2) => StopReason::MemoryAbort,
            Some(3) => StopReason::PauseBound,
            Some(4) => StopReason::DiskFloor,
            _ => StopReason::Caller(code),
        }
    }

    /// Name of the reason in a report (`interrupted.reason`).
    pub fn as_str(self) -> &'static str {
        match self {
            StopReason::Caller(_) => "cancelled",
            StopReason::Deadline => "deadline",
            StopReason::MemoryAbort => "memory_abort",
            StopReason::PauseBound => "pause_bound",
            StopReason::DiskFloor => "disk_floor",
        }
    }

    /// Job coverage-gap kind and detail (lowercase job vocabulary), or `None` for a
    /// caller's cancellation, which is recorded as an interruption.
    pub fn job_gap(self) -> Option<(&'static str, Option<&'static str>)> {
        match self {
            StopReason::Caller(_) => None,
            StopReason::Deadline => Some(("deadline", None)),
            StopReason::MemoryAbort => Some(("resource_termination", Some("memory_abort"))),
            StopReason::PauseBound => Some(("resource_termination", Some("pause_bound"))),
            StopReason::DiskFloor => Some(("resource_termination", Some("disk_floor"))),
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
    let s = match read_bounded(std::path::Path::new(&format!("/proc/{pid}/stat")), PROC_SMALL_CAP) {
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

/// Fields after the parenthesised comm ([`stat_fields_after_comm`]).
fn parse_process_stat(s: &str) -> Option<ProcessStat> {
    let f = stat_fields_after_comm(s)?;
    // 1-based field n is f[n - 3]: state = 3, starttime = 22.
    let state = f.first()?.chars().next()?;
    let start_ticks = f.get(19)?.parse().ok()?;
    Some(ProcessStat { state, start_ticks })
}

/// Write `data` to `path` so that `path` is either absent/unchanged or complete
/// (temp file in the same directory, fsync, rename, directory fsync). Mode 0640.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    write_atomic_with(path, |w| w.write_all(data))
}

/// [`write_atomic`] for content that is written piece by piece and never complete in memory.
pub fn write_atomic_with(
    path: &std::path::Path,
    write: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>,
) -> std::io::Result<()> {
    write_atomic_mode(path, 0o640, write)
}

/// Whether [`write_operator_file`] may write to `path`: nothing is there, or a regular file. The mode for
/// the new file, which never gives anyone a right that an existing file did not give.
pub fn check_operator_file(path: &std::path::Path) -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0o640),
        Err(e) => Err(e),
        Ok(m) if m.is_file() => Ok(m.mode() & 0o640),
        Ok(m) => {
            let what = if m.is_symlink() { "a symbolic link" } else { "not a regular file" };
            Err(std::io::Error::other(format!("it exists and is {what}; it was not changed. Give the name of a file")))
        }
    }
}

/// Write a file whose name a person gave, atomically. The write replaces the name, so a link or a device of
/// that name would be lost, with root rights also `/dev/null` or `/dev/stdout`: both are refused.
pub fn write_operator_file(
    path: &std::path::Path,
    write: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>,
) -> std::io::Result<()> {
    write_atomic_mode(path, check_operator_file(path)?, write)
}

fn write_atomic_mode(
    path: &std::path::Path,
    mode: u32,
    write: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    let name = path.file_name().ok_or_else(|| std::io::Error::other("output path has no file name"))?;
    let tmp = dir.join(format!(".{}.tmp-{}", name.to_string_lossy(), std::process::id()));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        let mut w = std::io::BufWriter::with_capacity(1 << 16, &mut f);
        write(&mut w)?;
        w.flush()?;
        drop(w);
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

/// Result of [`try_lock_exclusive`]. The file is open for reading and writing in both cases.
#[derive(Debug)]
pub enum TryLock {
    /// Locked by this call, until the file is dropped or the process ends.
    Held(std::fs::File),
    /// Another open file holds the lock.
    Busy(std::fs::File),
}

/// Exclusive advisory lock on `path` if it is free, without waiting (created 0640 if absent,
/// never through a symlink). It can be held for a whole job: the kernel releases it when the
/// process ends for any reason.
pub fn try_lock_exclusive(path: &std::path::Path) -> std::io::Result<TryLock> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o640)
        .custom_flags(NOFOLLOW_FLAG)
        .open(path)?;
    match rustix::fs::flock(f.as_fd(), rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(TryLock::Held(f)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(TryLock::Busy(f)),
        Err(e) => Err(e.into()),
    }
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
/// Returns the `O_PATH` descriptor of `path` and whether this call created `path` itself
/// (`mkdirat` succeeded), or `None` if it does not exist (`create` unset).
fn walk_dir(
    path: &std::path::Path,
    policy: &paths::TrustPolicy,
    create: Option<u32>,
) -> Result<Option<(std::os::fd::OwnedFd, bool)>, DirError> {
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
    let mut created = false;
    for (i, name) in comps.iter().enumerate().skip(start) {
        shown.push(name);
        let target = i + 1 == comps.len();
        let next = match open_component(&cur, name, &shown, policy, target)? {
            Some(fd) => fd,
            None => {
                let Some(target_mode) = create else { return Ok(None) };
                let mode = if target { target_mode } else { DIR_MODE };
                match rustix::fs::mkdirat(&cur, *name, Mode::from_raw_mode(mode)) {
                    Ok(()) => created = target,
                    // Created meanwhile by someone else: it is used as found, never claimed.
                    Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(dir_io(&shown, e)),
                }
                open_component(&cur, name, &shown, policy, target)?.ok_or_else(|| dir_io(&shown, rustix::io::Errno::NOENT))?
            }
        };
        cur = next;
    }
    Ok(Some((cur, created)))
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
    ensure_app_dir(path, mode, policy).map(AppDir::into_fd)
}

/// [`ensure_dir`], returning the managed application directory: its descriptor, its path
/// and whether this call created it. Permission changes are made only through this handle
/// ([`AppDir::set_mode_if_created`], [`set_tree_mode`]): iMVScan changes the mode of a
/// directory it created, and of entries below a managed directory that its own user owns,
/// never of a directory that already existed or of anything outside the managed tree.
pub fn ensure_app_dir(path: &std::path::Path, mode: u32, policy: &paths::TrustPolicy) -> Result<AppDir, DirError> {
    use rustix::fs::{Mode, OFlags};
    let (fd, created) = walk_dir(path, policy, Some(mode))?.ok_or_else(|| dir_io(path, rustix::io::Errno::NOENT))?;
    // "." relative to the O_PATH descriptor is the same directory: no path is resolved again.
    let fd =
        rustix::fs::openat(&fd, ".", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(|e| dir_io(path, e))?;
    Ok(AppDir { fd, path: path.to_path_buf(), created })
}

/// A managed application directory, opened and trust-checked by [`ensure_app_dir`].
#[derive(Debug)]
pub struct AppDir {
    fd: std::os::fd::OwnedFd,
    path: std::path::PathBuf,
    created: bool,
}

impl AppDir {
    /// The directory, opened read-only.
    pub fn fd(&self) -> &std::os::fd::OwnedFd {
        &self.fd
    }

    /// The path it was opened at (for messages and for removal by path).
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// This call created the directory (it did not exist before).
    pub fn created(&self) -> bool {
        self.created
    }

    pub fn into_fd(self) -> std::os::fd::OwnedFd {
        self.fd
    }

    /// Set `mode` on the directory if this process created it; a directory that already
    /// existed keeps its mode and owner (an unsafe one was refused when it was opened; a
    /// safe one is never "repaired"). Returns whether the mode was set.
    pub fn set_mode_if_created(&self, mode: u32) -> std::io::Result<bool> {
        if !self.created {
            return Ok(false);
        }
        rustix::fs::fchmod(&self.fd, rustix::fs::Mode::from_raw_mode(mode))?;
        Ok(true)
    }
}

/// Why [`open_regular`] gave no file.
#[derive(Debug)]
pub enum OpenError {
    /// The opened descriptor is not a regular file (a FIFO, device, directory or socket was
    /// found, or swapped in, at the path). Nothing was read from it.
    NotRegular(rustix::fs::FileType),
    /// The open itself failed (`NotFound`, `PermissionDenied`, `ELOOP` for a symlink when
    /// symlinks are refused, ...).
    Io(std::io::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::NotRegular(t) => write!(f, "not a regular file ({t:?})"),
            OpenError::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<OpenError> for std::io::Error {
    fn from(e: OpenError) -> Self {
        match e {
            OpenError::Io(e) => e,
            e @ OpenError::NotRegular(_) => std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()),
        }
    }
}

impl OpenError {
    /// The path does not exist.
    pub fn is_not_found(&self) -> bool {
        matches!(self, OpenError::Io(e) if e.kind() == std::io::ErrorKind::NotFound)
    }
}

/// Open `path` for reading and check, on the opened descriptor, that it is a regular file.
///
/// This is the one way signature, generation, feed and state code opens a file it will
/// verify (size, digest, type) and then use: the returned [`std::fs::File`] is both what is
/// checked and what is read, so a file renamed, replaced or swapped at `path` after the
/// open can never be read instead (no second open by name). Type and size come from
/// `fstat` on the descriptor, never from a separate `stat` of the path. The open uses
/// `O_NONBLOCK | O_NOCTTY`, so a FIFO or device found at the path is never waited on and
/// never becomes a controlling terminal; it is refused before anything is read.
/// `nofollow`: a symlink at `path` is refused (`ELOOP`) instead of followed.
pub fn open_regular(path: &std::path::Path, nofollow: bool) -> Result<std::fs::File, OpenError> {
    use rustix::fs::{FileType, Mode, OFlags};
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    if nofollow {
        flags |= OFlags::NOFOLLOW;
    }
    let fd = rustix::fs::open(path, flags, Mode::empty()).map_err(|e| OpenError::Io(e.into()))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| OpenError::Io(e.into()))?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => Ok(std::fs::File::from(fd)),
        t => Err(OpenError::NotRegular(t)),
    }
}

/// The whole content of the regular file `path`, opened once with [`open_regular`]. A file larger
/// than `cap` bytes is refused (`InvalidData`), never read in part.
pub fn read_regular(path: &std::path::Path, nofollow: bool, cap: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let f = open_regular(path, nofollow)?;
    let mut buf = Vec::new();
    f.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("larger than the limit of {cap} bytes for this file")));
    }
    Ok(buf)
}

/// [`read_regular`] of a text file (UTF-8).
pub fn read_regular_text(path: &std::path::Path, nofollow: bool, cap: u64) -> std::io::Result<String> {
    String::from_utf8(read_regular(path, nofollow, cap)?)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8 text"))
}

/// Size of an opened file, from its descriptor.
pub fn file_len(f: &std::fs::File) -> std::io::Result<u64> {
    Ok(f.metadata()?.len())
}

/// `path` names a regular file (symlinks followed), from an `O_PATH` descriptor: for listings
/// only. Whoever reads the file opens it with [`open_regular`], which checks it again.
pub fn names_regular_file(path: &std::path::Path) -> bool {
    open_path(path).is_ok_and(|(_, st)| rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::RegularFile)
}

/// The regular files listed in the directory `dir`, sorted; a symlink is not followed and not
/// listed. For listings only, as [`names_regular_file`].
pub fn regular_entries(dir: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut v: Vec<_> = std::fs::read_dir(dir)?.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).map(|e| e.path()).collect();
    v.sort();
    Ok(v)
}

/// Bytes of the files below `dir` (symlinks not followed): a figure to show, never a check.
pub fn tree_size(dir: &std::path::Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => tree_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

/// `fsync` the directory `path` (after creating, renaming or linking entries in it). The
/// directory is opened `O_DIRECTORY`: nothing else is ever opened, or read, by this call.
pub fn sync_dir(path: &std::path::Path) -> std::io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(path, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
    rustix::fs::fsync(&fd)?;
    Ok(())
}

/// Metadata of `path` (symlinks followed) taken on an `O_PATH` descriptor, returned with
/// it: no read access is needed and nothing is read. A later use of the file must go
/// through this descriptor ([`reopen_regular`]), never through the path again.
pub fn open_path(path: &std::path::Path) -> std::io::Result<(std::os::fd::OwnedFd, rustix::fs::Stat)> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
    let st = rustix::fs::fstat(&fd)?;
    Ok((fd, st))
}

/// [`open_path`] of `path` itself: a symlink is not followed, and its own metadata is returned
/// (`lstat` semantics on a descriptor). Nothing is read.
pub fn open_path_nofollow(path: &std::path::Path) -> std::io::Result<(std::os::fd::OwnedFd, rustix::fs::Stat)> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(path, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?;
    let st = rustix::fs::fstat(&fd)?;
    Ok((fd, st))
}

/// Open a directory itself, not through a symlink, to lock it.
pub fn open_dir_nofollow(path: &std::path::Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    Ok(rustix::fs::open(path, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?)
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

/// Set `dir_mode` on the entry `name` of the managed directory `base` (a directory) and on
/// every directory below it, and `file_mode` (if any) on every regular file below it.
/// Nothing is followed: each entry is opened `O_PATH | O_NOFOLLOW` relative to its
/// directory and changed with `fchmod` on its own descriptor; symlinks and other file types
/// are left alone.
///
/// Only what iMVScan's own user created is changed: a directory or file owned by another
/// user, and a regular file with more than one hard link (a link to a file elsewhere), are
/// left unchanged and refused ([`paths::Violation::Unmanaged`]); the first refusal is
/// returned after the rest of the tree was processed. `name` must be one normal component
/// (no `/`, `.` or `..`), so nothing outside `base` is reached. An entry that does not
/// exist is not an error; one that cannot be opened as a directory is refused.
pub fn set_tree_mode(base: &AppDir, name: &std::ffi::OsStr, dir_mode: u32, file_mode: Option<u32>) -> Result<(), DirError> {
    use rustix::fs::{Mode, OFlags};
    let shown = base.path.join(name);
    use std::os::unix::ffi::OsStrExt;
    // One normal component: no separator (a trailing `/` would make the open follow a
    // symlink despite O_NOFOLLOW), not empty, not `.` or `..`.
    if name.is_empty() || name.as_bytes().contains(&b'/') || name == "." || name == ".." {
        return Err(DirError::Untrusted(paths::UntrustedPath { component: shown, violation: paths::Violation::ParentComponent }));
    }
    let dir =
        match rustix::fs::openat(&base.fd, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                // Name the refusal from the entry itself (an O_PATH open has no side effect).
                let link = rustix::fs::openat(&base.fd, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
                    .and_then(|fd| rustix::fs::fstat(&fd))
                    .is_ok_and(|st| rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Symlink);
                let violation = if link { paths::Violation::Symlink } else { paths::Violation::NotDirectory };
                return Err(DirError::Untrusted(paths::UntrustedPath { component: shown, violation }));
            }
            Err(e) => return Err(dir_io(&shown, e)),
        };
    let euid = rustix::process::geteuid().as_raw();
    let st = rustix::fs::fstat(&dir).map_err(|e| dir_io(&shown, e))?;
    if st.st_uid != euid {
        return Err(unmanaged(shown, &st));
    }
    let mut refused = None;
    set_tree_mode_at(dir, &shown, dir_mode, file_mode, 0, euid, &mut refused);
    refused.map_or(Ok(()), Err)
}

fn unmanaged(component: std::path::PathBuf, st: &rustix::fs::Stat) -> DirError {
    DirError::Untrusted(paths::UntrustedPath { component, violation: paths::Violation::Unmanaged { uid: st.st_uid, links: st.st_nlink } })
}

fn set_tree_mode_at(
    dir: std::os::fd::OwnedFd,
    shown: &std::path::Path,
    dir_mode: u32,
    file_mode: Option<u32>,
    depth: usize,
    euid: u32,
    refused: &mut Option<DirError>,
) {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::os::unix::ffi::OsStrExt;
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
            let Ok(st) = rustix::fs::fstat(&fd) else { continue };
            let entry = || shown.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory if st.st_uid != euid => {
                    refused.get_or_insert_with(|| unmanaged(entry(), &st));
                }
                FileType::Directory => {
                    if let Ok(sub) = rustix::fs::openat(&fd, ".", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()) {
                        set_tree_mode_at(sub, &entry(), dir_mode, file_mode, depth + 1, euid, refused);
                    }
                }
                FileType::RegularFile if file_mode.is_some() && (st.st_uid != euid || st.st_nlink != 1) => {
                    refused.get_or_insert_with(|| unmanaged(entry(), &st));
                }
                FileType::RegularFile => {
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
    use crate::private_dir::PrivateDir;
    use std::time::Duration;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_796_472_000_123); // 2026-12-05T12:00:00.123Z
        assert_eq!(rfc3339_utc(t), "2026-12-05T12:00:00.123Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(rfc3339_utc(leap), "2000-02-29T00:00:00.000Z");
    }

    fn unmanaged_entry(r: Result<(), DirError>) -> std::path::PathBuf {
        match r {
            Err(DirError::Untrusted(u)) if matches!(u.violation, paths::Violation::Unmanaged { .. }) => u.component,
            other => panic!("expected an unmanaged-entry refusal, got {other:?}"),
        }
    }

    #[test]
    fn set_tree_mode_changes_descriptors_and_never_follows_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = PrivateDir::new("treemode");
        let base = ensure_app_dir(&root.join("base"), 0o755, &paths::TrustPolicy::unenforced()).unwrap();
        let (tree, outside) = (base.path().join("tree"), root.join("outside"));
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(tree.join("sub/f"), b"x").unwrap();
        std::fs::write(outside.join("secret"), b"x").unwrap();
        std::fs::set_permissions(outside.join("secret"), std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(outside.join("secret"), tree.join("link-file")).unwrap();
        symlink(&outside, tree.join("link-dir")).unwrap();
        symlink(&outside, base.path().join("link-tree")).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let name = |n: &str| std::ffi::OsString::from(n);
        set_tree_mode(&base, &name("tree"), 0o550, Some(0o440)).unwrap();
        assert_eq!((mode(&tree), mode(&tree.join("sub")), mode(&tree.join("sub/f"))), (0o550, 0o550, 0o440));
        assert_eq!(mode(&outside.join("secret")), 0o600, "followed a symlink to a file");
        assert_ne!(mode(&outside), 0o550, "followed a symlink to a directory");
        set_tree_mode(&base, &name("tree"), 0o750, None).unwrap();
        assert_eq!((mode(&tree), mode(&tree.join("sub")), mode(&tree.join("sub/f"))), (0o750, 0o750, 0o440));
        // A symlink given as the tree itself is refused, not followed.
        let before = mode(&outside);
        match set_tree_mode(&base, &name("link-tree"), 0o500, None) {
            Err(DirError::Untrusted(u)) => assert_eq!(u.violation, paths::Violation::Symlink),
            other => panic!("{other:?}"),
        }
        assert_eq!(mode(&outside), before);
        // The entry is one component of the managed directory: nothing outside it is reached.
        for bad in ["../outside", "tree/sub", ".", "..", "", "link-tree/"] {
            assert!(set_tree_mode(&base, &name(bad), 0o500, None).is_err(), "{bad}");
        }
        assert_eq!(mode(&outside), before);
        assert_eq!(mode(&tree.join("sub")), 0o750);
        set_tree_mode(&base, &name("missing"), 0o500, None).unwrap();
    }

    /// Regression (permission reach): a regular file in the tree that is a hard link to a
    /// file elsewhere was re-moded, which changed the file elsewhere. It is now refused and
    /// left unchanged; the rest of the tree is still processed.
    #[test]
    fn set_tree_mode_refuses_hard_linked_files_and_leaves_them_unchanged() {
        use std::os::unix::fs::PermissionsExt;
        let root = PrivateDir::new("treelink");
        let base = ensure_app_dir(&root.join("base"), 0o755, &paths::TrustPolicy::unenforced()).unwrap();
        let tree = base.path().join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        let foreign = root.join("outside/config");
        std::fs::write(&foreign, b"x").unwrap();
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&foreign, tree.join("linked")).unwrap();
        std::fs::write(tree.join("own"), b"y").unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let refused = unmanaged_entry(set_tree_mode(&base, std::ffi::OsStr::new("tree"), 0o550, Some(0o440)));
        assert_eq!(refused, tree.join("linked"));
        assert_eq!(mode(&foreign), 0o644, "the file outside the tree was re-moded through its hard link");
        assert_eq!(mode(&tree.join("own")), 0o440, "the rest of the tree is still processed");
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Regression (permission reach): a directory that already existed kept its mode only by
    /// luck of the caller; [`AppDir::set_mode_if_created`] changes only a directory this
    /// call created.
    #[test]
    fn existing_directory_mode_is_never_changed() {
        use std::os::unix::fs::PermissionsExt;
        let root = PrivateDir::new("appdir");
        std::fs::create_dir_all(root.join("existing")).unwrap();
        std::fs::set_permissions(root.join("existing"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let policy = paths::TrustPolicy::unenforced();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let d = ensure_app_dir(&root.join("existing"), 0o700, &policy).unwrap();
        assert!(!d.created());
        assert!(!d.set_mode_if_created(0o700).unwrap());
        assert_eq!(mode(&root.join("existing")), 0o755);
        let n = ensure_app_dir(&root.join("new"), 0o700, &policy).unwrap();
        assert!(n.created());
        assert!(n.set_mode_if_created(0o700).unwrap());
        assert_eq!(mode(&root.join("new")), 0o700);
        assert!(!ensure_app_dir(&root.join("new"), 0o700, &policy).unwrap().created(), "a second call finds it");
    }

    /// Verify and use from the same descriptor: what `open_regular` returns is what is read,
    /// even after the path was replaced; a FIFO is refused without waiting; a symlink is
    /// refused when asked.
    #[test]
    fn open_regular_reads_the_opened_file_after_a_swap_and_refuses_non_regular() {
        use std::io::Read;
        let base = PrivateDir::new("openreg");
        let p = base.join("rules.ndb");
        std::fs::write(&p, b"original").unwrap();
        let mut f = open_regular(&p, true).unwrap();
        // The path is swapped after the open (and after any check made on `f`).
        std::fs::write(base.join("evil"), b"replaced").unwrap();
        std::fs::rename(base.join("evil"), &p).unwrap();
        let mut got = String::new();
        f.read_to_string(&mut got).unwrap();
        assert_eq!(got, "original", "the swapped-in file was read");
        // A FIFO is refused at once (O_NONBLOCK), never waited on.
        let fifo = base.join("fifo.ndb");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo, rustix::fs::FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o600), 0).unwrap();
        assert!(matches!(open_regular(&fifo, false), Err(OpenError::NotRegular(rustix::fs::FileType::Fifo))));
        assert!(matches!(open_regular(&base, false), Err(OpenError::NotRegular(rustix::fs::FileType::Directory))));
        // A symlink: refused with nofollow, followed (to a regular file) otherwise.
        std::os::unix::fs::symlink(&p, base.join("link.ndb")).unwrap();
        assert!(
            matches!(open_regular(&base.join("link.ndb"), true), Err(OpenError::Io(e)) if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()))
        );
        assert!(open_regular(&base.join("link.ndb"), false).is_ok());
        assert!(open_regular(&base.join("missing"), false).unwrap_err().is_not_found());
    }

    #[test]
    fn read_bounded_refuses_oversized_and_non_utf8_files() {
        let base = PrivateDir::new("readbounded");
        std::fs::write(base.join("exact"), b"abcd").unwrap();
        std::fs::write(base.join("over"), b"abcde").unwrap();
        std::fs::write(base.join("bin"), [0xff, 0xfe]).unwrap();
        assert_eq!(read_bounded(&base.join("exact"), 4).unwrap(), "abcd");
        assert_eq!(read_bounded(&base.join("over"), 4).unwrap_err().kind(), std::io::ErrorKind::InvalidData, "never truncated");
        assert_eq!(read_bounded(&base.join("bin"), 4).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(read_bounded(&base.join("missing"), 4).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        assert!(peak_rss_bytes().is_some_and(|b| b > 0), "unchanged behaviour on the real /proc");
        assert!(cpu_time_ms().is_some());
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

    /// Regression (slice panic): the CPU-time parser sliced two bytes past the last `)`,
    /// which panicked when `)` was the last byte or was followed by a multi-byte character.
    /// Truncated, hostile and overflowing texts give `None`, never a panic.
    #[test]
    fn cpu_ticks_parser_never_panics_on_truncated_or_hostile_stat() {
        let ok = "4242 (im ) (vscan) S 1 4242 4242 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 987654";
        assert_eq!(parse_cpu_ticks(ok), Some(8), "utime 5 + stime 3, comm with spaces and parentheses");
        for hostile in ["", ")", "1 (x)", "1 (x) ", "1 (x)\u{e9}", "1 (x)\u{e9} S", "1 (\u{e9})", "(", "1 (x) S 1 2 3"] {
            assert_eq!(parse_cpu_ticks(hostile), None, "{hostile:?}");
            assert_eq!(parse_process_stat(hostile), None, "{hostile:?}");
        }
        let max = u64::MAX;
        assert_eq!(parse_cpu_ticks(&format!("1 (x) S 1 1 1 0 -1 0 0 0 0 0 {max} 1 0")), None, "utime + stime overflows");
        assert_eq!(parse_peak_rss(&format!("VmHWM:\t{max} kB\n")), None, "kB to bytes overflows");
        assert_eq!(parse_peak_rss("VmHWM:\t2 kB\n"), Some(2048));
        assert_eq!(parse_status_kb("VmHWM:\t2 kB\nVmRSS:\t1 kB\n", "VmRSS:"), Some(1024));
        assert_eq!(parse_peak_rss("VmHWM:"), None);
    }
}
