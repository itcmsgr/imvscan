// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Descriptor-based discovery that never follows symlinks and does not cross mounts by default
// Implements: SEC-005
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — walker implementation and symlink/FIFO regression tests
// Assisted-by: Claude Code (Anthropic) — stoppable walk for cancellation
// =============================================================================
//! Descriptor-based filesystem discovery (HLD §5 steps 2–3, SEC-005).
//!
//! * Explicit roots are resolved once by the scan job before the walk (like
//!   `find -H`); the walker never follows a symlink it meets during traversal.
//!   A root that is still a symlink here (dangling, a loop, or replaced after
//!   resolution) is an error for that root, never a silent skip.
//! * Every directory is opened relative to its parent descriptor with
//!   `O_DIRECTORY | O_NOFOLLOW`; paths are never re-resolved. The opened
//!   descriptor must be the object the pre-open `statx` saw (device, inode,
//!   mount); otherwise the directory is reported `ChangedDuringScan` and not
//!   descended into.
//! * Only regular files become scan candidates; symlinks, FIFOs, sockets and
//!   devices are reported as policy skips, never opened.
//! * Mount boundaries are not crossed unless requested (`STATX_MNT_ID`, with a
//!   `st_dev` fallback when the kernel does not report a mount id).
//! * Pending subdirectories are opened lazily, so open descriptors stay bounded
//!   by depth, not by directory fan-out.

use std::ffi::{CString, OsStr};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Statx, StatxFlags, openat, statx};
use rustix::io::Errno;

use super::Identity;
use crate::model::Reason;

/// A regular file ready to be opened by the reader.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub dir: Arc<OwnedFd>,
    pub name: CString,
    pub path: PathBuf,
    pub ident: Identity,
}

#[derive(Debug)]
pub enum WalkEvent {
    File(Candidate),
    Skipped { path: PathBuf, size: u64, reason: Reason },
    Error { path: PathBuf, reason: Reason },
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WalkOptions {
    pub cross_mounts: bool,
}

const STATX_MASK: StatxFlags = StatxFlags::BASIC_STATS.union(StatxFlags::MNT_ID);

#[derive(Clone, Copy, PartialEq, Eq)]
enum MountKey {
    MntId(u64),
    Dev(u32, u32),
}

fn mount_key(s: &Statx) -> MountKey {
    if StatxFlags::from_bits_retain(s.stx_mask).contains(StatxFlags::MNT_ID) {
        MountKey::MntId(s.stx_mnt_id)
    } else {
        MountKey::Dev(s.stx_dev_major, s.stx_dev_minor)
    }
}

pub fn errno_reason(e: Errno) -> Reason {
    match e {
        Errno::ACCESS | Errno::PERM => Reason::PermissionDenied,
        other => Reason::IoError(other.to_string()),
    }
}

fn kind_name(ft: FileType) -> &'static str {
    match ft {
        FileType::Fifo => "fifo",
        FileType::Socket => "socket",
        FileType::CharacterDevice => "char_device",
        FileType::BlockDevice => "block_device",
        _ => "unknown",
    }
}

fn open_dir_at(dir: &OwnedFd, name: &CString) -> Result<OwnedFd, Errno> {
    openat(dir, name.as_c_str(), OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
}

/// Device, inode and mount of a statx result: what must not change between the
/// pre-open `statx` and the opened descriptor.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ObjectKey {
    dev: (u32, u32),
    ino: u64,
    mount: MountKey,
}

fn object_key(s: &Statx) -> ObjectKey {
    ObjectKey { dev: (s.stx_dev_major, s.stx_dev_minor), ino: s.stx_ino, mount: mount_key(s) }
}

/// The opened directory is still the object `expected` describes.
fn same_dir(fd: &OwnedFd, expected: ObjectKey) -> bool {
    statx(fd, c"", AtFlags::EMPTY_PATH, STATX_MASK).is_ok_and(|s| object_key(&s) == expected)
}

/// Error for a root that is still a symlink at walk time: the reason the kernel
/// gives for following it (dangling, loop), or `ChangedDuringScan` if it now
/// resolves (it was replaced after the job resolved the root).
fn symlink_root_reason(root: &Path) -> Reason {
    match statx(CWD, root, AtFlags::empty(), StatxFlags::TYPE) {
        Ok(_) => Reason::ChangedDuringScan,
        Err(e) => errno_reason(e),
    }
}

/// Walk `roots`, emitting events to `sink`. Deterministic order (names sorted per directory).
pub fn walk(roots: &[PathBuf], opts: WalkOptions, sink: impl FnMut(WalkEvent)) {
    walk_until(roots, opts, &|| false, sink);
}

/// [`walk`] that stops as soon as `stop()` returns true (checked before every root,
/// directory and entry); nothing is emitted after that.
pub fn walk_until(roots: &[PathBuf], opts: WalkOptions, stop: &dyn Fn() -> bool, mut sink: impl FnMut(WalkEvent)) {
    for root in roots {
        if stop() {
            return;
        }
        walk_root(root, opts, stop, &mut sink);
    }
}

fn walk_root(root: &Path, opts: WalkOptions, stop: &dyn Fn() -> bool, sink: &mut impl FnMut(WalkEvent)) {
    let st = match statx(CWD, root, AtFlags::SYMLINK_NOFOLLOW, STATX_MASK) {
        Ok(s) => s,
        Err(e) => return sink(WalkEvent::Error { path: root.to_path_buf(), reason: errno_reason(e) }),
    };
    let ft = FileType::from_raw_mode(st.stx_mode.into());
    match ft {
        FileType::Directory => {
            let fd = match openat(CWD, root, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => Arc::new(fd),
                Err(e) => return sink(WalkEvent::Error { path: root.to_path_buf(), reason: errno_reason(e) }),
            };
            if !same_dir(&fd, object_key(&st)) {
                return sink(WalkEvent::Error { path: root.to_path_buf(), reason: Reason::ChangedDuringScan });
            }
            walk_tree(fd, root.to_path_buf(), mount_key(&st), opts, stop, sink);
        }
        FileType::RegularFile => {
            // A file given directly as a root: open its parent without following its final
            // component, check the entry is still the file classified above, then treat it
            // like a tree entry (the reader re-checks identity when it opens the file).
            let parent = root.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            let name = root.file_name().unwrap_or(OsStr::new(""));
            let Ok(cname) = CString::new(name.as_bytes()) else {
                return sink(WalkEvent::Error { path: root.to_path_buf(), reason: Reason::IoError("invalid file name".into()) });
            };
            let pfd = match openat(CWD, parent, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => fd,
                Err(e) => {
                    let reason = Reason::IoError(format!("cannot open parent: {e}"));
                    return sink(WalkEvent::Error { path: root.to_path_buf(), reason });
                }
            };
            match statx(&pfd, cname.as_c_str(), AtFlags::SYMLINK_NOFOLLOW, STATX_MASK) {
                Ok(s) if object_key(&s) == object_key(&st) => {}
                Ok(_) => return sink(WalkEvent::Error { path: root.to_path_buf(), reason: Reason::ChangedDuringScan }),
                Err(e) => return sink(WalkEvent::Error { path: root.to_path_buf(), reason: errno_reason(e) }),
            }
            sink(WalkEvent::File(Candidate {
                dir: Arc::new(pfd),
                name: cname,
                path: root.to_path_buf(),
                ident: Identity::from_statx(&st),
            }));
        }
        FileType::Symlink => sink(WalkEvent::Error { path: root.to_path_buf(), reason: symlink_root_reason(root) }),
        other => sink(WalkEvent::Skipped { path: root.to_path_buf(), size: 0, reason: Reason::NotRegularFile(kind_name(other).into()) }),
    }
}

/// Pending directory: opened lazily from its parent descriptor.
struct Pending {
    parent: Arc<OwnedFd>,
    name: CString,
    path: PathBuf,
    key: ObjectKey,
}

fn walk_tree(
    root_fd: Arc<OwnedFd>,
    root_path: PathBuf,
    root_mount: MountKey,
    opts: WalkOptions,
    stop: &dyn Fn() -> bool,
    sink: &mut impl FnMut(WalkEvent),
) {
    // Process the root directly, then pending subdirectories (DFS).
    let mut stack: Vec<Pending> = Vec::new();
    list_dir(&root_fd, &root_path, root_mount, opts, stop, sink, &mut stack);
    while let Some(p) = stack.pop() {
        if stop() {
            return;
        }
        let fd = match open_dir_at(&p.parent, &p.name) {
            Ok(fd) => Arc::new(fd),
            Err(e) => {
                sink(WalkEvent::Error { path: p.path, reason: errno_reason(e) });
                continue;
            }
        };
        drop(p.parent);
        if !same_dir(&fd, p.key) {
            sink(WalkEvent::Error { path: p.path, reason: Reason::ChangedDuringScan });
            continue;
        }
        list_dir(&fd, &p.path, root_mount, opts, stop, sink, &mut stack);
    }
}

fn list_dir(
    dir: &Arc<OwnedFd>,
    dir_path: &Path,
    root_mount: MountKey,
    opts: WalkOptions,
    stop: &dyn Fn() -> bool,
    sink: &mut impl FnMut(WalkEvent),
    stack: &mut Vec<Pending>,
) {
    let mut names: Vec<CString> = Vec::new();
    match Dir::read_from(dir.as_ref()) {
        Ok(d) => {
            for entry in d {
                match entry {
                    Ok(e) => {
                        let n = e.file_name();
                        if n.to_bytes() != b"." && n.to_bytes() != b".." {
                            names.push(n.to_owned());
                        }
                    }
                    Err(e) => {
                        sink(WalkEvent::Error { path: dir_path.to_path_buf(), reason: errno_reason(e) });
                        break;
                    }
                }
            }
        }
        Err(e) => return sink(WalkEvent::Error { path: dir_path.to_path_buf(), reason: errno_reason(e) }),
    }
    names.sort();
    let mut subdirs = Vec::new();
    for name in names {
        if stop() {
            return;
        }
        let path = dir_path.join(OsStr::from_bytes(name.to_bytes()));
        let st = match statx(dir.as_ref(), name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW, STATX_MASK) {
            Ok(s) => s,
            Err(e) => {
                sink(WalkEvent::Error { path, reason: errno_reason(e) });
                continue;
            }
        };
        match FileType::from_raw_mode(st.stx_mode.into()) {
            FileType::RegularFile => {
                sink(WalkEvent::File(Candidate { dir: Arc::clone(dir), name, path, ident: Identity::from_statx(&st) }));
            }
            FileType::Directory => {
                if !opts.cross_mounts && mount_key(&st) != root_mount {
                    sink(WalkEvent::Skipped { path, size: 0, reason: Reason::OtherMount });
                } else {
                    subdirs.push(Pending { parent: Arc::clone(dir), name, path, key: object_key(&st) });
                }
            }
            FileType::Symlink => sink(WalkEvent::Skipped { path, size: st.stx_size, reason: Reason::Symlink }),
            other => sink(WalkEvent::Skipped { path, size: 0, reason: Reason::NotRegularFile(kind_name(other).into()) }),
        }
    }
    // Reverse so that popping yields subdirectories in sorted order.
    subdirs.reverse();
    stack.extend(subdirs);
}
