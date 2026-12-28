// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Bounded single-pass file reader: type-checked descriptor-relative open, identity re-check, size-gated, sparse-aware and deadline-bounded hashing
// Implements: ADR-012, D-04, SEC-006
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — reader implementation and file-mutation regression tests
// Assisted-by: Claude Code (Anthropic) — partial digests and identity re-check for reads after the walk
// =============================================================================
//! Bounded, single-pass file reader (D-04 / ADR-012).
//!
//! * Opened relative to the parent directory descriptor, never by path, in two steps
//!   (see [Open sequence](#open-sequence)): no file is opened for reading before it is
//!   known to be a regular file.
//! * Identity is checked after open and after read (SEC-006).
//! * Up to `max_body` bytes are kept in one buffer that feeds every body engine.
//!   Larger files are streamed only if a hash signature can match a file of
//!   that size (size gating); body engines are then reported as not run.
//! * One pass: the hashers and the body buffer are fed from the same reads.
//! * Scanned files are never memory-mapped.
//!
//! # Open sequence
//!
//! Opening a FIFO, a device or a socket for reading can have side effects (a FIFO
//! open interacts with its writers, a tape device rewinds), and a candidate can be
//! replaced by such a node between discovery and open. The reader therefore:
//!
//! 1. opens the name with `O_PATH | O_NOFOLLOW` relative to the parent directory
//!    descriptor: no read access, and no driver or FIFO open, whatever the type;
//! 2. checks with `statx` on that descriptor that it is a regular file; anything else
//!    is reported as [`Reason::ChangedDuringScan`] and never opened;
//! 3. reopens that same inode for reading (`O_RDONLY | O_NONBLOCK | O_NOCTTY`, plus
//!    `O_NOATIME` when permitted) through `/proc/self/fd/<n>` of the `O_PATH`
//!    descriptor, and checks that the new descriptor is the same inode.
//!
//! The kernel resolves `/proc/self/fd/<n>` to the inode the descriptor holds, not to a
//! name, so a rename or replacement after step 2 cannot substitute another file. Linux
//! has no other way to upgrade an `O_PATH` descriptor (`openat` rejects an empty path,
//! and `openat2` has no such mode). `/proc` is trusted to be the kernel's procfs:
//! replacing it needs the privileges of the scanner itself. Without `/proc` the file is
//! not opened at all and is reported with an explicit I/O reason. A file whose identity
//! differs from the one seen during discovery (same type, content changed) is read and
//! flagged [`Reason::ChangedDuringScan`], as before.
//!
//! # Whole-file digests: exactness and cost
//!
//! A digest is always computed over every byte of the file, holes included, so
//! it equals `md5sum` / `sha1sum` / `sha256sum` of the file. Holes are found with
//! `SEEK_DATA` / `SEEK_HOLE` and are **not read**: the reader feeds the hashers
//! (and the body buffer) the exact number of zero bytes the hole contains. A hole
//! therefore costs hashing CPU but no I/O. The probe runs only for files whose
//! allocated blocks are fewer than their size; a filesystem without `SEEK_DATA`
//! is read sequentially, with the same result.
//!
//! Hashing, including the zero-feeding of holes, stops cooperatively when the
//! job must stop (cancellation, job deadline) or the file has been worked on for too
//! long ([`ReadControl::object`]). A stopped read returns no digest at all and the
//! explicit reason [`Reason::HashIncomplete`], followed by [`Reason::DeadlineReached`]
//! or [`Reason::StalledTimeout`] when that was the cause: a hash rule that could not be evaluated is never
//! reported as evaluated.
//!
//! # Sparse files: the hole budget
//!
//! A file's declared size costs an attacker nothing (`truncate -s 1T`), but
//! feeding its holes to the hashers costs CPU in proportion to that size. While
//! hashing, the zeros fed for holes are therefore bounded by the data actually
//! read from the file so far ([`HoleBudget`]):
//!
//! ```text
//! hole zeros fed  <=  base + factor x data bytes read
//! ```
//!
//! The bound is checked when a hole is reached, before any of its zeros are fed,
//! so a file that is mostly holes stops at once instead of after hashing them.
//! Because only the data read so far counts, a long hole is judged against the
//! data that precedes it, never against data the file may claim to hold later.
//! A file over the budget is stopped like a cancelled hash: no digest,
//! [`Reason::HashIncomplete`] plus [`Reason::SparseHoleBudget`], and no body
//! engine runs on it. Reads that hash nothing are not bounded (their body
//! buffer is already bounded by `max_body`).
//!
//! On a filesystem without `SEEK_DATA` holes cannot be told apart from data:
//! they are read from disk like any other bytes, so their cost is I/O-bound
//! like a dense file of the same size and no hole budget applies.
//!
//! A digest the caller already holds for the identical file identity (see
//! [`ReadControl::known`]) is reused instead of recomputed.
//!
//! # Reads after the walk
//!
//! The duplicate comparison reads some files again once the walk is over and its directory
//! descriptors are closed. [`candidate_at`] rebuilds a candidate from its path: the parent
//! directory is opened component by component, never through a symlink, and the file then
//! goes through the same open sequence and identity checks as any other. A path that now
//! leads to another file is [`Reason::ChangedDuringScan`]; one that is gone is an I/O error.

use std::ffi::CString;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use std::sync::Arc;

use md5::Md5;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, SeekFrom, StatxFlags, fstatfs, openat, seek, statx};
use rustix::io::{Errno, pread};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::walker::{Candidate, errno_reason};
use super::{Identity, Storage};
use crate::governor::ObjectBudget;
use crate::model::Reason;

const CHUNK: usize = 64 * 1024;
const TMPFS: u32 = 0x0102_1994;
const RAMFS: u32 = 0x8584_58F6;

#[derive(Debug, Clone, Copy, Default)]
pub struct HashWant {
    pub md5: bool,
    pub sha1: bool,
    pub sha256: bool,
}

impl HashWant {
    pub fn any(&self) -> bool {
        self.md5 || self.sha1 || self.sha256
    }
}

#[derive(Debug, Default, Clone)]
pub struct Digests {
    pub md5: Option<[u8; 16]>,
    pub sha1: Option<[u8; 20]>,
    pub sha256: Option<[u8; 32]>,
}

/// Bytes fed to each hasher for one file: data read plus the zeros of holes.
/// This is the hashing CPU cost; a reused digest counts zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HashedBytes {
    pub md5: u64,
    pub sha1: u64,
    pub sha256: u64,
}

/// Bound on the zeros fed to the hashers for the holes of one sparse file:
/// at most `base + factor × data bytes read so far`. Both may be 0 (no hole
/// byte is hashed). The default is 1 GiB + 4 × data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoleBudget {
    pub base: u64,
    pub factor: u64,
}

impl HoleBudget {
    pub const DEFAULT_BASE: u64 = 1 << 30;
    pub const DEFAULT_FACTOR: u64 = 4;

    /// Hole zeros allowed in total once `data_bytes` bytes of data have been read.
    pub fn allowance(&self, data_bytes: u64) -> u64 {
        self.base.saturating_add(self.factor.saturating_mul(data_bytes))
    }
}

impl Default for HoleBudget {
    fn default() -> Self {
        HoleBudget { base: Self::DEFAULT_BASE, factor: Self::DEFAULT_FACTOR }
    }
}

/// Caller controls for one read. The default is unbounded, with nothing reused.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReadControl<'a> {
    /// Budget of the file, with the job's one stop path: polled between chunks while hashing.
    pub object: Option<&'a ObjectBudget<'a>>,
    /// Digests already known for a file identity (for example from the incremental
    /// cache). Used only if the identity equals the one seen at open.
    pub known: Option<(&'a Identity, &'a Digests)>,
    /// Bound on the hole zeros fed to the hashers (None = no bound).
    pub hole_budget: Option<HoleBudget>,
}

impl ReadControl<'_> {
    /// Whether to stop now, and the reason to report besides `HashIncomplete`, if any.
    fn stop(&self) -> Option<Option<Reason>> {
        self.object?.poll().err().map(|r| r.file_reason())
    }
}

#[derive(Debug)]
pub struct ReadOutcome {
    /// True when the whole file is in the body buffer (body engines may run).
    pub body_complete: bool,
    pub size: u64,
    /// Bytes actually read from the file (holes are not read).
    pub bytes_read: u64,
    /// Bytes of holes covered without reading.
    pub hole_bytes: u64,
    pub hashed: HashedBytes,
    pub digests: Digests,
    pub reasons: Vec<Reason>,
    /// The file lies in memory (tmpfs, ramfs), or its file system is not known: its times need not follow its content.
    /// A tmpfs below an overlay is not recognised.
    pub in_memory: bool,
}

/// Open and read `c`. `body` is a reusable per-worker buffer; on success it
/// holds `min(size, max_body)` bytes. `want` is decided from the size seen at open.
pub fn read_candidate(
    c: &Candidate,
    max_body: usize,
    want_for_size: impl Fn(u64) -> HashWant,
    body: &mut Vec<u8>,
) -> Result<ReadOutcome, (Reason, u64)> {
    read_candidate_with(c, max_body, want_for_size, body, &ReadControl::default())
}

/// Where the hashers and the body buffer receive their bytes.
struct Sink<'b> {
    md5: Option<Md5>,
    sha1: Option<Sha1>,
    sha256: Option<Sha256>,
    hashed: HashedBytes,
    body: &'b mut Vec<u8>,
    keep_limit: usize,
}

impl Sink<'_> {
    fn hashing(&self) -> bool {
        self.md5.is_some() || self.sha1.is_some() || self.sha256.is_some()
    }

    fn feed(&mut self, data: &[u8]) {
        let n = data.len() as u64;
        if let Some(h) = self.md5.as_mut() {
            h.update(data);
            self.hashed.md5 += n;
        }
        if let Some(h) = self.sha1.as_mut() {
            h.update(data);
            self.hashed.sha1 += n;
        }
        if let Some(h) = self.sha256.as_mut() {
            h.update(data);
            self.hashed.sha256 += n;
        }
        if self.body.len() < self.keep_limit {
            let take = (self.keep_limit - self.body.len()).min(data.len());
            self.body.extend_from_slice(&data[..take]);
        }
    }
}

/// How the stream ended.
enum End {
    Eof,
    /// The file grew past its size at open while being read.
    Grew,
    /// Stopped while hashing: cancellation, or the time limit that is named.
    Stopped(Option<Reason>),
    /// The next hole would exceed the hole budget while hashing.
    HoleBudget,
}

#[derive(Default)]
struct Progress {
    /// Logical offset covered so far (read bytes + hole bytes).
    pos: u64,
    bytes_read: u64,
    holes: u64,
}

struct Stream<'s, 'b, 'c> {
    fd: &'s OwnedFd,
    /// Growth guard: covering more than this means the file is growing.
    limit: u64,
    ctl: &'s ReadControl<'c>,
    sink: &'s mut Sink<'b>,
    p: Progress,
}

impl Stream<'_, '_, '_> {
    fn stop(&self) -> Option<End> {
        if self.sink.hashing() { self.ctl.stop().map(End::Stopped) } else { None }
    }

    /// Feed the zeros of the hole `[pos, to)` without reading it (`buf` is scratch space).
    fn hole(&mut self, to: u64, buf: &mut [u8; CHUNK]) -> Option<End> {
        // Checked before any zero of this hole is fed. Beyond the growth guard the
        // file is growing, which the guard below reports.
        if self.sink.hashing()
            && let Some(b) = self.ctl.hole_budget
        {
            let len = to.min(self.limit.saturating_add(1)).saturating_sub(self.p.pos);
            if self.p.holes.saturating_add(len) > b.allowance(self.p.bytes_read) {
                return Some(End::HoleBudget);
            }
        }
        buf.fill(0);
        while self.p.pos < to {
            if let Some(end) = self.stop() {
                return Some(end);
            }
            let k = (to - self.p.pos).min(CHUNK as u64) as usize;
            self.sink.feed(&buf[..k]);
            self.p.pos += k as u64;
            self.p.holes += k as u64;
            if self.p.pos > self.limit {
                return Some(End::Grew);
            }
        }
        None
    }

    fn run(&mut self, maybe_sparse: bool) -> Result<End, Errno> {
        let mut chunk = [0u8; CHUNK];
        let mut probe = maybe_sparse;
        // End of the data extent at `pos` (valid while `probe` and `pos < data_end`).
        let mut data_end = 0u64;
        loop {
            // Nothing is read during a pause, and never faster than the job may.
            if let Some(o) = self.ctl.object {
                o.gate();
            }
            if let Some(end) = self.stop() {
                return Ok(end);
            }
            if probe && self.p.pos >= data_end {
                let pos = self.p.pos;
                match seek(self.fd, SeekFrom::Data(pos)) {
                    Ok(d) if d > pos => {
                        if let Some(end) = self.hole(d, &mut chunk) {
                            return Ok(end);
                        }
                        continue;
                    }
                    Ok(_) => match seek(self.fd, SeekFrom::Hole(pos)) {
                        Ok(h) if h > pos => data_end = h,
                        _ => probe = false,
                    },
                    // No data at or after `pos`: the rest of the file up to EOF is a hole.
                    Err(Errno::NXIO) => {
                        probe = false;
                        if let Ok(eof) = seek(self.fd, SeekFrom::End(0))
                            && eof > pos
                            && let Some(end) = self.hole(eof, &mut chunk)
                        {
                            return Ok(end);
                        }
                        continue;
                    }
                    // Filesystem without SEEK_DATA support: plain sequential reads.
                    Err(_) => probe = false,
                }
            }
            let want_n = if probe { (data_end - self.p.pos).min(CHUNK as u64) as usize } else { CHUNK };
            let mut read = || pread(self.fd, &mut chunk[..want_n], self.p.pos);
            let got = match self.ctl.object {
                Some(o) => o.read(read),
                None => read(),
            };
            let n = match got {
                Ok(0) => return Ok(End::Eof),
                Ok(n) => n,
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e),
            };
            self.sink.feed(&chunk[..n]);
            self.p.pos += n as u64;
            self.p.bytes_read += n as u64;
            if self.p.pos > self.limit {
                return Ok(End::Grew);
            }
        }
    }
}

/// Open `c` for reading only once it is known to be a regular file (see the
/// [open sequence](self#open-sequence)): `O_PATH | O_NOFOLLOW`, type check, then a
/// reopen of that very inode.
fn open_regular(c: &Candidate) -> Result<OwnedFd, (Reason, u64)> {
    let opath = openat(c.dir.as_ref(), c.name.as_c_str(), OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| (errno_reason(e), 0))?;
    crate::platform::failure::fault_point("reader_after_opath");
    let st = statx(&opath, c"", AtFlags::EMPTY_PATH, StatxFlags::TYPE).map_err(|e| (errno_reason(e), 0))?;
    if FileType::from_raw_mode(st.stx_mode.into()) != FileType::RegularFile {
        return Err((Reason::ChangedDuringScan, 0));
    }
    reopen(&opath, PROC_SELF_FD)
}

const PROC_SELF_FD: &str = "/proc/self/fd";

/// Reopen the checked `O_PATH` descriptor for reading through `proc_fd` (the
/// `/proc/self/fd` directory; a parameter so that its absence can be tested).
fn reopen(opath: &OwnedFd, proc_fd: &str) -> Result<OwnedFd, (Reason, u64)> {
    use crate::platform::ReopenError;
    let first = crate::platform::reopen_regular_via(opath, proc_fd, OFlags::NOATIME);
    // O_NOATIME is only allowed for the file owner (or CAP_FOWNER).
    let r = match first {
        Err(ReopenError::Open(Errno::PERM)) => crate::platform::reopen_regular_via(opath, proc_fd, OFlags::empty()),
        r => r,
    };
    r.map_err(|e| match e {
        ReopenError::NoProc(e) => {
            (Reason::IoError(format!("not opened: {proc_fd} is unavailable ({e}), so the file cannot be opened safely")), 0)
        }
        ReopenError::Open(e) => (errno_reason(e), 0),
        // Not the inode that was checked: never read.
        ReopenError::Mismatch => (Reason::ChangedDuringScan, 0),
    })
}

/// [`read_candidate`] with caller controls (stop path, hole budget, known digests).
pub fn read_candidate_with(
    c: &Candidate,
    max_body: usize,
    want_for_size: impl Fn(u64) -> HashWant,
    body: &mut Vec<u8>,
    ctl: &ReadControl<'_>,
) -> Result<ReadOutcome, (Reason, u64)> {
    body.clear();
    let fd = open_regular(c)?;
    let st = statx(&fd, c"", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS).map_err(|e| (errno_reason(e), 0))?;
    let at_open = Identity::from_statx(&st);
    let mut reasons = Vec::new();
    if at_open != c.ident {
        reasons.push(Reason::ChangedDuringScan);
    }
    let size = at_open.size;
    let in_memory = !fstatfs(&fd).is_ok_and(|s| !matches!(s.f_type as u32, TMPFS | RAMFS));
    let want = want_for_size(size);
    let oversized = size > max_body as u64;

    // Reuse a known digest only for the identical identity; compute the others.
    let known = ctl.known.filter(|(id, _)| **id == at_open).map(|(_, d)| d);
    let reused = Digests {
        md5: known.and_then(|d| d.md5).filter(|_| want.md5),
        sha1: known.and_then(|d| d.sha1).filter(|_| want.sha1),
        sha256: known.and_then(|d| d.sha256).filter(|_| want.sha256),
    };
    if !oversized {
        // The size is known: room for exactly this file, where growing by doubling could hold two copies.
        body.reserve_exact(size as usize);
    }
    let mut sink = Sink {
        md5: (want.md5 && reused.md5.is_none()).then(Md5::new),
        sha1: (want.sha1 && reused.sha1.is_none()).then(Sha1::new),
        sha256: (want.sha256 && reused.sha256.is_none()).then(Sha256::new),
        hashed: HashedBytes::default(),
        body,
        keep_limit: if oversized { 0 } else { max_body },
    };

    // An oversized file with nothing left to hash is not read at all.
    let skip = oversized && !sink.hashing();
    let (end, p) = if skip {
        (End::Eof, Progress::default())
    } else {
        // Fewer allocated 512-byte blocks than bytes: the file may have holes.
        let maybe_sparse = st.stx_blocks.saturating_mul(512) < size;
        let mut s = Stream { fd: &fd, limit: size.max(max_body as u64) + 1, ctl, sink: &mut sink, p: Progress::default() };
        match s.run(maybe_sparse) {
            Ok(end) => (end, s.p),
            Err(e) => return Err((errno_reason(e), s.p.bytes_read)),
        }
    };
    let stopped = matches!(end, End::Stopped(_) | End::HoleBudget);
    match end {
        End::Eof => {}
        // File is growing while we read: stop, it is unstable.
        End::Grew => reasons.push(Reason::ChangedDuringScan),
        End::Stopped(why) => reasons.extend([Some(Reason::HashIncomplete), why].into_iter().flatten()),
        End::HoleBudget => reasons.extend([Reason::HashIncomplete, Reason::SparseHoleBudget]),
    }
    // Post-read identity check.
    match statx(fd.as_fd(), c"", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS) {
        Ok(st2) if Identity::from_statx(&st2) == at_open => {}
        _ => reasons.push(Reason::ChangedDuringScan),
    }
    if !skip && !stopped && p.pos != size {
        reasons.push(Reason::ChangedDuringScan);
    }
    if oversized {
        reasons.push(Reason::SizeLimit);
    }
    let Sink { md5, sha1, sha256, hashed, body, .. } = sink;
    if oversized || stopped {
        body.clear();
    }
    // A stopped read has no complete digest: none is returned, so no hash rule is evaluated.
    let digests = if stopped {
        Digests::default()
    } else {
        Digests {
            md5: reused.md5.or_else(|| md5.map(|h| h.finalize().into())),
            sha1: reused.sha1.or_else(|| sha1.map(|h| h.finalize().into())),
            sha256: reused.sha256.or_else(|| sha256.map(|h| h.finalize().into())),
        }
    };
    Ok(ReadOutcome {
        body_complete: !oversized && !stopped,
        size,
        bytes_read: p.bytes_read,
        hole_bytes: p.holes,
        hashed,
        digests,
        reasons,
        in_memory,
    })
}

/// Bytes at each end of a file that a partial digest covers.
pub const PARTIAL_EDGE: usize = CHUNK;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 over the size (8 bytes, little endian), the first and the last [`PARTIAL_EDGE`]
/// bytes of a file. It can prove two files different, never equal.
pub fn partial_digest(size: u64, head: &[u8], tail: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(size.to_le_bytes()).chain_update(head).chain_update(tail).finalize().into()
}

/// The candidate at `path` with the identity seen at discovery (see
/// [reads after the walk](self#reads-after-the-walk)).
pub fn candidate_at(path: &Path, ident: Identity, storage: Storage) -> Result<Candidate, Reason> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let bad_name = || Reason::IoError("invalid file name".into());
    let name = path.file_name().and_then(|n| CString::new(n.as_bytes()).ok()).ok_or_else(bad_name)?;
    let start = if path.is_absolute() { c"/" } else { c"." };
    let mut dir = openat(CWD, start, flags, Mode::empty()).map_err(errno_reason)?;
    for c in path.parent().into_iter().flat_map(Path::components) {
        if let Component::Normal(_) | Component::ParentDir = c {
            dir = openat(&dir, c.as_os_str(), flags, Mode::empty()).map_err(errno_reason)?;
        }
    }
    Ok(Candidate { dir: Arc::new(dir), name, path: path.to_path_buf(), ident, storage, owner: None, mode: 0 })
}

/// The file that is at `path` now, with its present identity; its parent directories are opened as in
/// [`candidate_at`]. Anything but a regular file is refused, a symlink as [`Reason::Symlink`].
pub fn candidate_now(path: &Path) -> Result<Candidate, Reason> {
    let unknown = Identity { dev_major: 0, dev_minor: 0, ino: 0, size: 0, mtime: (0, 0), ctime: (0, 0) };
    let mut c = candidate_at(path, unknown, Storage::default())?;
    let st = statx(c.dir.as_ref(), c.name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT, StatxFlags::BASIC_STATS)
        .map_err(errno_reason)?;
    match FileType::from_raw_mode(st.stx_mode.into()) {
        FileType::RegularFile => {}
        FileType::Symlink => return Err(Reason::Symlink),
        _ => return Err(Reason::NotRegularFile("other".into())),
    }
    (c.ident, c.storage) = (Identity::from_statx(&st), Storage::from_statx(&st));
    Ok(c)
}

/// The partial digest of `c` (larger than two edges) and the bytes read for it. Fails with
/// [`Reason::ChangedDuringScan`] unless the file has the identity of `c` before the first
/// and after the last read.
pub fn read_partial(c: &Candidate) -> Result<([u8; 32], u64), (Reason, u64)> {
    let fd = open_regular(c)?;
    check_identity(&fd, c).map_err(|r| (r, 0))?;
    let mut edges = vec![0u8; 2 * PARTIAL_EDGE];
    let mut read = 0;
    for (i, edge) in edges.chunks_mut(PARTIAL_EDGE).enumerate() {
        let start = if i == 0 { 0 } else { c.ident.size.saturating_sub(PARTIAL_EDGE as u64) };
        let mut done = 0;
        while done < edge.len() {
            match pread(&fd, &mut edge[done..], start + done as u64) {
                Ok(0) => return Err((Reason::ChangedDuringScan, read)),
                Ok(n) => {
                    done += n;
                    read += n as u64;
                }
                Err(Errno::INTR) => {}
                Err(e) => return Err((errno_reason(e), read)),
            }
        }
    }
    check_identity(&fd, c).map_err(|r| (r, read))?;
    let (head, tail) = edges.split_at(PARTIAL_EDGE);
    Ok((partial_digest(c.ident.size, head, tail), read))
}

fn check_identity(fd: &OwnedFd, c: &Candidate) -> Result<(), Reason> {
    let st = statx(fd, c"", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS).map_err(errno_reason)?;
    if Identity::from_statx(&st) == c.ident { Ok(()) } else { Err(Reason::ChangedDuringScan) }
}

fn open_path(c: &Candidate) -> Result<OwnedFd, Reason> {
    openat(c.dir.as_ref(), c.name.as_c_str(), OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).map_err(errno_reason)
}

/// Whether `c` still is the file that was discovered, without opening it for reading.
pub fn still_identical(c: &Candidate) -> Result<(), Reason> {
    check_identity(&open_path(c)?, c)
}

/// Whether files on the filesystem of `c` can share extents (reflinks, snapshots,
/// deduplication). Only filesystems known not to are answered with `false`.
pub fn may_share_extents(c: &Candidate) -> bool {
    const EXT: u32 = 0xEF53;
    const VFAT: u32 = 0x4D44;
    const EXFAT: u32 = 0x2011_BAB0;
    let kind = open_path(c).ok().and_then(|fd| fstatfs(&fd).ok()).and_then(|s| u32::try_from(s.f_type).ok());
    !matches!(kind, Some(EXT | TMPFS | RAMFS | VFAT | EXFAT))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    /// Without `/proc/self/fd` the file is not opened at all and the reason says why.
    #[test]
    fn without_proc_the_file_is_skipped_with_an_explicit_reason() {
        let d = PrivateDir::new("reader");
        let f = d.join("noproc");
        std::fs::write(&f, b"data").unwrap();
        let opath = rustix::fs::open(&f, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let r = reopen(&opath, "/nonexistent-imvscan-proc/fd");
        let _ = std::fs::remove_file(&f);
        match r {
            Err((Reason::IoError(m), 0)) => assert!(m.contains("unavailable") && m.contains("not opened"), "{m}"),
            other => panic!("{other:?}"),
        }
        // With /proc the same descriptor reopens for reading.
        let f2 = d.join("proc");
        std::fs::write(&f2, b"data").unwrap();
        let opath = rustix::fs::open(&f2, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let fd = reopen(&opath, PROC_SELF_FD).unwrap();
        let _ = std::fs::remove_file(&f2);
        let mut b = [0u8; 8];
        assert_eq!(pread(&fd, &mut b, 0).unwrap(), 4);
    }
}
