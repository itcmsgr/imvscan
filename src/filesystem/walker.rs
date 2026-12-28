// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Descriptor-based discovery that never follows symlinks, does not cross mounts by default and never enters pseudo filesystems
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
// Assisted-by: Claude Code (Anthropic) — pseudo-filesystem exclusion by filesystem type
// Assisted-by: Claude Code (Anthropic) — owner of a discovered file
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
//! * Pseudo filesystems ([`PSEUDO_FILESYSTEMS`]) are never entered, also when mounts are
//!   crossed. Every root, and every directory or file on another mount than the directory
//!   that lists it, is classified by the filesystem type of its opened descriptor
//!   (`fstatfs`), never by its path. A pseudo filesystem below a root is a policy skip; as
//!   a root it is an error (the scan job refuses it before the walk, [`pseudo_root`]). A
//!   type that cannot be read is an error and the object is not entered. Any other type is
//!   storage.
//! * Network filesystems ([`NETWORK_FILESYSTEMS`]) below a root are policy skips too, also when mounts are
//!   crossed; a root on one is scanned, because it was named (ADR-073). A FUSE filesystem is one if the mount
//!   table names a known network type; any other FUSE type is storage.
//! * Listing a directory triggers no automount.
//! * Pending subdirectories are opened lazily, so open descriptors stay bounded
//!   by depth, not by directory fan-out.

use std::ffi::{CString, OsStr};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Statx, StatxFlags, fstatfs, openat, statx};
use rustix::io::Errno;

use super::{Identity, Kind, Meta, Storage};
use crate::model::Reason;
use crate::platform::topology;

/// A regular file ready to be opened by the reader.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub dir: Arc<OwnedFd>,
    pub name: CString,
    pub path: PathBuf,
    pub ident: Identity,
    pub storage: Storage,
    /// Owner (uid, gid) at discovery, for the report only: not part of the identity (a change of
    /// owner changes the ctime, which is). None for a candidate that was not taken from the walk.
    pub owner: Option<(u32, u32)>,
    /// Permission bits at discovery, known when the owner is; not part of the identity either.
    pub mode: u32,
}

impl Candidate {
    /// The metadata of discovery. None for a candidate that was not taken from the walk.
    pub fn meta(&self) -> Option<Meta> {
        let (uid, gid) = self.owner?;
        Some(Meta { kind: Kind::File, mode: self.mode, uid, gid, size: self.ident.size, mtime: self.ident.mtime })
    }
}

/// An object that is no scan candidate, as it was found ([`WalkOptions::describe`]).
#[derive(Debug)]
pub struct Object {
    pub path: PathBuf,
    /// None: it could not be looked at.
    pub meta: Option<Meta>,
    /// What a symbolic link names.
    pub target: Option<Vec<u8>>,
    /// It is on another mount than the directory above it.
    pub mount: bool,
    /// A directory whose content the walk is going to list.
    pub entered: bool,
    /// Why something is missing here.
    pub problem: Option<Reason>,
}

impl Object {
    /// From its `statx`, without anything special.
    fn new(path: &Path, s: &Statx) -> Object {
        Object { path: path.to_path_buf(), meta: Some(Meta::from_statx(s)), target: None, mount: false, entered: false, problem: None }
    }

    fn not_seen(path: &Path, reason: &Reason) -> Object {
        Object { path: path.to_path_buf(), meta: None, target: None, mount: false, entered: false, problem: Some(reason.clone()) }
    }

    /// The symbolic link `name` with what it names, or why that is not known.
    fn link(dir: &OwnedFd, name: &CString, path: &Path, s: &Statx) -> Object {
        let mut o = Object::new(path, s);
        match rustix::fs::readlinkat(dir, name.as_c_str(), Vec::new()) {
            Ok(t) => o.target = Some(t.into_bytes()),
            Err(e) => o.problem = Some(errno_reason(e)),
        }
        o
    }
}

#[derive(Debug)]
pub enum WalkEvent {
    File(Candidate),
    Skipped {
        path: PathBuf,
        size: u64,
        reason: Reason,
    },
    Error {
        path: PathBuf,
        reason: Reason,
    },
    /// A FUSE filesystem below a root that is walked. Whether its files lie on another machine is not known.
    FuseEntered(PathBuf),
    /// Only with [`WalkOptions::describe`], beside the other events and before those of anything below it.
    Object(Object),
    /// Only with [`WalkOptions::describe`]: the content of this directory, sent before as an object, is not or
    /// not completely known.
    NotListed {
        path: PathBuf,
        reason: Reason,
    },
}

impl WalkEvent {
    /// The error of an object that is not on storage or not known to be; a policy skip is none.
    fn error(&self) -> Option<Reason> {
        if let WalkEvent::Error { reason, .. } = self { Some(reason.clone()) } else { None }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WalkOptions {
    pub cross_mounts: bool,
    /// Also send every object that is no candidate: directories, links and what could not be looked at.
    pub describe: bool,
}

const STATX_MASK: StatxFlags = StatxFlags::BASIC_STATS.union(StatxFlags::MNT_ID);

/// Filesystem types (`statfs` magic) that hold kernel interfaces, not stored files. devtmpfs
/// is not here: it reports the tmpfs magic, and what it holds besides device nodes (never
/// opened) are ordinary files that must be scanned.
pub const PSEUDO_FILESYSTEMS: &[(u32, &str)] = &[
    (0x0000_9fa0, "proc"),
    (0x6265_6572, "sysfs"),
    (0x0000_1cd1, "devpts"),
    (0x0027_e0eb, "cgroup"),
    (0x6367_7270, "cgroup2"),
    (0x6462_6720, "debugfs"),
    (0x7472_6163, "tracefs"),
    (0x7363_6673, "securityfs"),
    (0xcafe_4a11, "bpf"),
    (0x6265_6570, "configfs"),
    (0x6573_5543, "fusectl"),
    (0x1980_0202, "mqueue"),
    (0x9584_58f6, "hugetlbfs"),
    (0x0000_0187, "autofs"),
    (0x4249_4e4d, "binfmt_misc"),
    (0x6165_676c, "pstore"),
    (0xde5e_81e4, "efivarfs"),
    (0x6759_6969, "rpc_pipefs"),
    (0x6e73_6673, "nsfs"),
    (0xf97c_ff8c, "selinuxfs"),
];

/// Filesystem types (`statfs` magic) whose files lie on another machine.
pub const NETWORK_FILESYSTEMS: &[(u32, &str)] = &[
    (0x0000_6969, "nfs"),
    (0x0000_517b, "smb"),
    (0xff53_4d42, "cifs"),
    (0xfe53_4d42, "smb2"),
    (0x00c3_6400, "ceph"),
    (0x5346_414f, "afs"),
    (0x6b41_4653, "afs"),
    (0x7375_7245, "coda"),
    (0x0bd0_0bd0, "lustre"),
];
/// The magic of every FUSE filesystem, whatever is behind it.
const FUSE: u32 = 0x6573_5546;

/// Reads the filesystem magic of an opened object (a parameter of the walk so that tests can
/// give any type, or a failure, without mounting anything).
type FsProbe<'a> = &'a dyn Fn(&OwnedFd) -> Result<u32, Errno>;

fn fs_magic(fd: &OwnedFd) -> Result<u32, Errno> {
    // The magic is 32 bits wide; the field's width and sign depend on the architecture.
    fstatfs(fd).map(|s| s.f_type as u32)
}

enum FsClass {
    Storage,
    Pseudo(&'static str),
    Network(&'static str),
    /// Local or on another machine: only the mount table says which.
    Fuse,
    /// The type could not be read: neither storage nor pseudo, so never entered.
    Unreadable(Reason),
}

fn fs_class(fd: &OwnedFd, probe: FsProbe<'_>) -> FsClass {
    match probe(fd) {
        Ok(magic) => {
            let of = |list: &[(u32, &'static str)]| list.iter().find(|(m, _)| *m == magic).map(|(_, name)| *name);
            match (of(PSEUDO_FILESYSTEMS), of(NETWORK_FILESYSTEMS)) {
                (Some(name), _) => FsClass::Pseudo(name),
                (None, Some(name)) => FsClass::Network(name),
                (None, None) if magic == FUSE => FsClass::Fuse,
                (None, None) => FsClass::Storage,
            }
        }
        Err(e) => FsClass::Unreadable(Reason::IoError(format!("not scanned: filesystem type unreadable ({e})"))),
    }
}

/// Why a root may not be walked, if its filesystem forbids it.
fn root_refusal(fd: &OwnedFd, probe: FsProbe<'_>) -> Option<Reason> {
    match fs_class(fd, probe) {
        FsClass::Storage | FsClass::Network(_) | FsClass::Fuse => None,
        FsClass::Pseudo(name) => Some(Reason::IoError(format!("not scanned: the root is on a pseudo filesystem ({name})"))),
        FsClass::Unreadable(reason) => Some(reason),
    }
}

/// The pseudo filesystem `root` lies on, if any. `None` also when that cannot be determined:
/// the walk then reports the error for that root.
pub fn pseudo_root(root: &Path) -> Option<&'static str> {
    let open = |extra| openat(CWD, root, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC | extra, Mode::empty());
    // O_DIRECTORY first: a root given explicitly may be an automount point.
    let fd = open(OFlags::DIRECTORY).or_else(|_| open(OFlags::empty())).ok()?;
    match fs_class(&fd, &fs_magic) {
        FsClass::Pseudo(name) => Some(name),
        FsClass::Storage | FsClass::Network(_) | FsClass::Fuse | FsClass::Unreadable(_) => None,
    }
}

/// The network filesystem that holds `path` or, if it does not exist yet, the nearest directory above it. Nothing is created.
/// `None` also when that is not known: a type that nobody knows is no reason to refuse a directory.
pub fn network_storage(path: &Path) -> Option<String> {
    network_storage_by(path, &fs_magic, topology::own_mounts)
}

fn network_storage_by(path: &Path, probe: FsProbe<'_>, mounts: impl FnOnce() -> Option<Vec<topology::Mount>>) -> Option<String> {
    let open = |p: &Path| openat(CWD, p, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty());
    let nearest = path.ancestors().find_map(|p| match open(p) {
        Err(Errno::NOENT) => None,
        r => Some(r.map(|fd| (p, fd))),
    });
    let (dir, fd) = nearest?.ok()?;
    match fs_class(&fd, probe) {
        FsClass::Network(name) => Some(name.to_string()),
        FsClass::Fuse => {
            let s = statx(&fd, c"", AtFlags::EMPTY_PATH, STATX_MASK).ok()?;
            // The mount table has no symlinks in its paths.
            fuse_network(&mounts()?, &dir.canonicalize().ok()?, (s.stx_dev_major, s.stx_dev_minor))
        }
        FsClass::Storage | FsClass::Pseudo(_) | FsClass::Unreadable(_) => None,
    }
}

/// What a walk needs besides its roots and its sink.
#[derive(Clone, Copy)]
struct Walk<'a> {
    opts: WalkOptions,
    stop: &'a dyn Fn() -> bool,
    gate: &'a dyn Fn() -> Duration,
    probe: FsProbe<'a>,
}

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

/// The opened descriptor is still the object `expected` describes.
fn same_object(fd: &OwnedFd, expected: ObjectKey) -> bool {
    statx(fd, c"", AtFlags::EMPTY_PATH, STATX_MASK).is_ok_and(|s| object_key(&s) == expected)
}

/// What becomes of an object on another mount.
enum Crossing {
    Enter,
    EnterFuse,
    Not(WalkEvent),
}

/// The object `name` of `dir` lies on another mount than `dir`: the event that keeps it out
/// of the walk, or that it is on storage. The type is read from an `O_PATH` descriptor
/// of that very object, which opens nothing for reading and triggers no automount.
fn crossing(dir: &OwnedFd, name: &CString, path: &Path, expected: ObjectKey, probe: FsProbe<'_>) -> Crossing {
    let error = |reason| Crossing::Not(WalkEvent::Error { path: path.to_path_buf(), reason });
    let fd = match openat(dir, name.as_c_str(), OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(e) => return error(errno_reason(e)),
    };
    if !same_object(&fd, expected) {
        return error(Reason::ChangedDuringScan);
    }
    let left_out = |reason| Crossing::Not(WalkEvent::Skipped { path: path.to_path_buf(), size: 0, reason });
    match fs_class(&fd, probe) {
        FsClass::Storage => Crossing::Enter,
        FsClass::Network(fs) => left_out(Reason::NetworkFilesystem(fs.to_string())),
        FsClass::Fuse => match topology::own_mounts().and_then(|m| fuse_network(&m, path, expected.dev)) {
            Some(fs) => left_out(Reason::NetworkFilesystem(fs)),
            None => Crossing::EnterFuse,
        },
        FsClass::Pseudo(fs) => left_out(Reason::PseudoFilesystem(fs.to_string())),
        FsClass::Unreadable(reason) => error(reason),
    }
}

/// The type of the FUSE filesystem at `path` if the mount table names a known network filesystem. Anything else, also a table that does
/// not have it, is storage: most FUSE filesystems are local, and what is left out must be known.
fn fuse_network(mounts: &[topology::Mount], path: &Path, dev: (u32, u32)) -> Option<String> {
    let m = topology::mount_for(mounts, path, Some(dev))?;
    topology::network_endpoint(&m.fstype, &m.source).map(|_| m.fstype.clone())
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

impl Walk<'_> {
    /// Waits as long as the gate wants, then says whether the walk ends here.
    fn stops(&self) -> bool {
        (self.gate)();
        (self.stop)()
    }

    fn describe(&self, sink: &mut impl FnMut(WalkEvent), object: impl FnOnce() -> Object) {
        if self.opts.describe {
            sink(WalkEvent::Object(object()));
        }
    }

    /// The object `path` could not be looked at.
    fn refuse(&self, sink: &mut impl FnMut(WalkEvent), path: &Path, reason: Reason) {
        self.describe(sink, || Object::not_seen(path, &reason));
        sink(WalkEvent::Error { path: path.to_path_buf(), reason });
    }

    /// The content of the directory `path` could not be listed, or not completely.
    fn not_listed(&self, sink: &mut impl FnMut(WalkEvent), path: &Path, reason: Reason) {
        if self.opts.describe {
            sink(WalkEvent::NotListed { path: path.to_path_buf(), reason: reason.clone() });
        }
        sink(WalkEvent::Error { path: path.to_path_buf(), reason });
    }
}

/// Walk `roots`, emitting events to `sink`. Deterministic order (names sorted per directory).
pub fn walk(roots: &[PathBuf], opts: WalkOptions, sink: impl FnMut(WalkEvent)) {
    walk_until(roots, opts, &|| false, &|| Duration::ZERO, sink);
}

/// [`walk`] that stops as soon as `stop()` returns true (checked before every root,
/// directory and entry); nothing is emitted after that. `gate()` comes before each of these checks and may wait; it ends nothing.
pub fn walk_until(roots: &[PathBuf], opts: WalkOptions, stop: &dyn Fn() -> bool, gate: &dyn Fn() -> Duration, sink: impl FnMut(WalkEvent)) {
    walk_roots(roots, Walk { opts, stop, gate, probe: &fs_magic }, sink);
}

fn walk_roots(roots: &[PathBuf], w: Walk<'_>, mut sink: impl FnMut(WalkEvent)) {
    for root in roots {
        if w.stops() {
            return;
        }
        walk_root(root, w, &mut sink);
    }
}

fn walk_root(root: &Path, w: Walk<'_>, sink: &mut impl FnMut(WalkEvent)) {
    let st = match statx(CWD, root, AtFlags::SYMLINK_NOFOLLOW, STATX_MASK) {
        Ok(s) => s,
        Err(e) => return w.refuse(sink, root, errno_reason(e)),
    };
    let ft = FileType::from_raw_mode(st.stx_mode.into());
    match ft {
        FileType::Directory => {
            let fd = match openat(CWD, root, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => Arc::new(fd),
                Err(e) => return w.refuse(sink, root, errno_reason(e)),
            };
            if !same_object(&fd, object_key(&st)) {
                return w.refuse(sink, root, Reason::ChangedDuringScan);
            }
            if let Some(reason) = root_refusal(&fd, w.probe) {
                return w.refuse(sink, root, reason);
            }
            if w.opts.describe {
                let mount = match statx(&fd, c"..", AtFlags::SYMLINK_NOFOLLOW, STATX_MASK) {
                    Ok(above) => mount_key(&above) != mount_key(&st),
                    Err(e) => return w.refuse(sink, root, errno_reason(e)),
                };
                w.describe(sink, || Object { mount, entered: true, ..Object::new(root, &st) });
            }
            walk_tree(fd, root.to_path_buf(), mount_key(&st), w, sink);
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
            let refusal = match openat(&pfd, cname.as_c_str(), OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) if same_object(&fd, object_key(&st)) => root_refusal(&fd, w.probe),
                Ok(_) => Some(Reason::ChangedDuringScan),
                Err(e) => Some(errno_reason(e)),
            };
            if let Some(reason) = refusal {
                return sink(WalkEvent::Error { path: root.to_path_buf(), reason });
            }
            sink(WalkEvent::File(Candidate {
                dir: Arc::new(pfd),
                name: cname,
                path: root.to_path_buf(),
                ident: Identity::from_statx(&st),
                storage: Storage::from_statx(&st),
                owner: Some((st.stx_uid, st.stx_gid)),
                mode: u32::from(st.stx_mode) & 0o7777,
            }));
        }
        FileType::Symlink => w.refuse(sink, root, symlink_root_reason(root)),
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

fn walk_tree(root_fd: Arc<OwnedFd>, root_path: PathBuf, root_mount: MountKey, w: Walk<'_>, sink: &mut impl FnMut(WalkEvent)) {
    // Process the root directly, then pending subdirectories (DFS).
    let mut stack: Vec<Pending> = Vec::new();
    list_dir(&root_fd, &root_path, root_mount, root_mount, w, sink, &mut stack);
    while let Some(p) = stack.pop() {
        if w.stops() {
            return;
        }
        let fd = match open_dir_at(&p.parent, &p.name) {
            Ok(fd) => Arc::new(fd),
            Err(e) => {
                w.not_listed(sink, &p.path, errno_reason(e));
                continue;
            }
        };
        drop(p.parent);
        if !same_object(&fd, p.key) {
            w.not_listed(sink, &p.path, Reason::ChangedDuringScan);
            continue;
        }
        list_dir(&fd, &p.path, p.key.mount, root_mount, w, sink, &mut stack);
    }
}

fn list_dir(
    dir: &Arc<OwnedFd>,
    dir_path: &Path,
    dir_mount: MountKey,
    root_mount: MountKey,
    w: Walk<'_>,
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
                        w.not_listed(sink, dir_path, errno_reason(e));
                        break;
                    }
                }
            }
        }
        Err(e) => return w.not_listed(sink, dir_path, errno_reason(e)),
    }
    names.sort();
    let mut subdirs = Vec::new();
    for name in names {
        if w.stops() {
            return;
        }
        let path = dir_path.join(OsStr::from_bytes(name.to_bytes()));
        let st = match statx(dir.as_ref(), name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT, STATX_MASK) {
            Ok(s) => s,
            Err(e) => {
                w.refuse(sink, &path, errno_reason(e));
                continue;
            }
        };
        let other_mount = mount_key(&st) != dir_mount;
        match FileType::from_raw_mode(st.stx_mode.into()) {
            FileType::RegularFile => {
                // A single file can be a mount of its own (a bind mount, a namespace handle).
                if other_mount {
                    match crossing(dir, &name, &path, object_key(&st), w.probe) {
                        Crossing::Enter => {}
                        Crossing::EnterFuse => sink(WalkEvent::FuseEntered(path.clone())),
                        Crossing::Not(ev) => {
                            w.describe(sink, || Object { mount: true, problem: ev.error(), ..Object::new(&path, &st) });
                            sink(ev);
                            continue;
                        }
                    }
                }
                let (ident, storage) = (Identity::from_statx(&st), Storage::from_statx(&st));
                let (owner, mode) = (Some((st.stx_uid, st.stx_gid)), u32::from(st.stx_mode) & 0o7777);
                sink(WalkEvent::File(Candidate { dir: Arc::clone(dir), name, path, ident, storage, owner, mode }));
            }
            FileType::Directory => {
                if !w.opts.cross_mounts && mount_key(&st) != root_mount {
                    w.describe(sink, || Object { mount: true, ..Object::new(&path, &st) });
                    sink(WalkEvent::Skipped { path, size: 0, reason: Reason::OtherMount });
                    continue;
                }
                let crossed = if other_mount { crossing(dir, &name, &path, object_key(&st), w.probe) } else { Crossing::Enter };
                if let Crossing::Not(ev) = crossed {
                    w.describe(sink, || Object { mount: true, problem: ev.error(), ..Object::new(&path, &st) });
                    sink(ev);
                } else {
                    if matches!(crossed, Crossing::EnterFuse) {
                        sink(WalkEvent::FuseEntered(path.clone()));
                    }
                    w.describe(sink, || Object { mount: other_mount, entered: true, ..Object::new(&path, &st) });
                    subdirs.push(Pending { parent: Arc::clone(dir), name, path, key: object_key(&st) });
                }
            }
            FileType::Symlink => {
                w.describe(sink, || Object::link(dir, &name, &path, &st));
                sink(WalkEvent::Skipped { path, size: st.stx_size, reason: Reason::Symlink });
            }
            other => {
                w.describe(sink, || Object::new(&path, &st));
                sink(WalkEvent::Skipped { path, size: 0, reason: Reason::NotRegularFile(kind_name(other).into()) });
            }
        }
    }
    // Reverse so that popping yields subdirectories in sorted order.
    subdirs.reverse();
    stack.extend(subdirs);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    /// (kind, path, reason) of every event of a walk with an injected filesystem type.
    fn events(root: &str, cross_mounts: bool, probe: FsProbe<'_>) -> Vec<(char, PathBuf, Option<Reason>)> {
        let mut out = Vec::new();
        let w = Walk { opts: WalkOptions { cross_mounts, ..Default::default() }, stop: &|| false, gate: &|| Duration::ZERO, probe };
        walk_roots(&[PathBuf::from(root)], w, |ev| {
            out.push(match ev {
                WalkEvent::File(c) => ('f', c.path, None),
                WalkEvent::Skipped { path, reason, .. } => ('s', path, Some(reason)),
                WalkEvent::Error { path, reason } => ('e', path, Some(reason)),
                WalkEvent::FuseEntered(path) => ('u', path, None),
                WalkEvent::Object(_) | WalkEvent::NotListed { .. } => panic!("not asked for"),
            });
        });
        out
    }

    fn class(magic: Result<u32, Errno>) -> Result<Option<&'static str>, Reason> {
        let fd = openat(CWD, "/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        match fs_class(&fd, &|_| magic) {
            FsClass::Storage | FsClass::Fuse => Ok(None),
            FsClass::Network(n) => Err(Reason::NetworkFilesystem(n.into())),
            FsClass::Pseudo(n) => Ok(Some(n)),
            FsClass::Unreadable(r) => Err(r),
        }
    }

    #[test]
    fn filesystem_types_are_classified_by_magic() {
        for (magic, name) in PSEUDO_FILESYSTEMS {
            assert_eq!(class(Ok(*magic)), Ok(Some(*name)));
        }
        let mut magics: Vec<u32> = PSEUDO_FILESYSTEMS.iter().map(|(m, _)| *m).collect();
        magics.sort_unstable();
        magics.dedup();
        assert_eq!(magics.len(), PSEUDO_FILESYSTEMS.len(), "no magic is listed twice");
        for (magic, name) in NETWORK_FILESYSTEMS {
            assert_eq!(class(Ok(*magic)), Err(Reason::NetworkFilesystem((*name).into())), "{magic:#x}");
            assert!(!PSEUDO_FILESYSTEMS.iter().any(|(m, _)| m == magic), "{magic:#x}");
        }
        // ext4, xfs, btrfs, tmpfs, ramfs, overlay, fuse, squashfs, zfs, and a type nobody knows.
        for storage in
            [0xef53, 0x5846_5342, 0x9123_683e, 0x0102_1994, 0x8584_58f6, 0x794c_7630, 0x6573_5546, 0x7371_7368, 0x2fc1_2fc1, 0x1234_5678]
        {
            assert_eq!(class(Ok(storage)), Ok(None), "{storage:#x}");
        }
        assert!(matches!(class(Err(Errno::NOSYS)), Err(Reason::IoError(m)) if m.contains("filesystem type unreadable")));
        // The real probe on filesystems every Linux host has.
        assert_eq!(pseudo_root(Path::new("/proc")), Some("proc"));
        assert_eq!(pseudo_root(Path::new("/proc/version")), Some("proc"));
        assert_eq!(pseudo_root(&PrivateDir::new("walker-root")), None);
        assert_eq!(pseudo_root(Path::new("/nonexistent-imvscan")), None);
    }

    /// ADR-073: a network filesystem below a root is named and not entered, also when mounts are crossed. A root on one is scanned.
    /// `/dev/pts` plays the share, because no mount can be made here.
    #[test]
    fn a_network_filesystem_is_scanned_only_when_it_is_named() {
        let nfs = |fd: &OwnedFd| Ok(if fs_magic(fd)? == 0x1cd1 { 0x6969 } else { 0x0102_1994 });
        let pts = |cross| events("/dev", cross, &nfs).into_iter().filter(|(_, p, _)| p.starts_with("/dev/pts")).collect::<Vec<_>>();
        let skipped = |r| vec![('s', PathBuf::from("/dev/pts"), Some(r))];
        assert_eq!(pts(true), skipped(Reason::NetworkFilesystem("nfs".into())));
        assert_eq!(pts(false), skipped(Reason::OtherMount), "without crossing it is another mount as before");
        // The mount table calls /dev/pts devpts, so as FUSE it is of no known network type: entered, and said.
        let fuse = |fd: &OwnedFd| Ok(if fs_magic(fd)? == 0x1cd1 { FUSE } else { 0x0102_1994 });
        let entered = events("/dev", true, &fuse).into_iter().filter(|e| e.0 == 'u').collect::<Vec<_>>();
        assert_eq!(entered, [('u', PathBuf::from("/dev/pts"), None)]);
        let d = PrivateDir::new("walker-net");
        std::fs::create_dir(d.join("a")).unwrap();
        std::fs::write(d.join("a/f"), b"x").unwrap();
        for magic in [0x6969, FUSE] {
            for cross in [false, true] {
                assert_eq!(events(d.to_str().unwrap(), cross, &|_| Ok(magic)), [('f', d.join("a/f"), None)], "{magic:#x} {cross}");
            }
        }
    }

    #[test]
    fn a_fuse_filesystem_is_a_network_one_only_if_the_mount_table_says_so() {
        let table = "30 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     40 30 0:50 / /srv/a rw - fuse.sshfs user@host:/ rw\n\
                     41 30 0:51 / /srv/b rw - fuse.mergerfs a:b rw\n\
                     42 30 0:52 / /srv/c rw - fuse web rw\n\
                     43 30 0:53 / /srv/d rw - fuse.s3fs bucket rw\n";
        let m = topology::parse_mountinfo(table).unwrap();
        let of = |p: &str, dev| fuse_network(&m, Path::new(p), dev);
        assert_eq!(of("/srv/a", (0, 50)), Some("fuse.sshfs".into()));
        assert_eq!(of("/srv/d", (0, 53)), Some("fuse.s3fs".into()));
        assert_eq!((of("/srv/b", (0, 51)), of("/srv/c", (0, 52))), (None, None));
        // The table and the object do not fit together: not known, so not left out.
        assert_eq!((of("/srv/a", (0, 99)), of("/srv/x", (8, 1))), (None, None));
    }

    /// A directory that does not exist yet is judged by the one that will hold it. Only a known network filesystem is named.
    #[test]
    fn storage_is_called_a_network_one_only_when_that_is_known() {
        let d = PrivateDir::new("walker-storage");
        let dir: &Path = &d;
        let new = dir.join("state/db");
        let of = |magic: Result<u32, Errno>, t: Option<&str>| network_storage_by(&new, &|_| magic, || topology::parse_mountinfo(t?));
        for (magic, name) in NETWORK_FILESYSTEMS {
            assert_eq!(of(Ok(*magic), None), Some(name.to_string()), "{magic:#x}");
        }
        // ext4, xfs, btrfs, tmpfs, overlay, zfs, proc, a type nobody knows, and one that cannot be read.
        for local in [0xef53, 0x5846_5342, 0x9123_683e, 0x0102_1994, 0x794c_7630, 0x2fc1_2fc1, 0x9fa0, 0x1234_5678] {
            assert_eq!(of(Ok(local), None), None, "{local:#x}");
        }
        assert_eq!(of(Err(Errno::IO), None), None);
        // FUSE: the mount table decides, and without a table nothing is known.
        let s = statx(CWD, dir, AtFlags::empty(), STATX_MASK).unwrap();
        let fuse = |fs: &str| {
            let table = format!("40 30 {}:{} / {} rw - {fs} source rw\n", s.stx_dev_major, s.stx_dev_minor, dir.display());
            of(Ok(FUSE), Some(table.as_str()))
        };
        assert_eq!((fuse("fuse.sshfs"), fuse("fuse.glusterfs")), (Some("fuse.sshfs".into()), Some("fuse.glusterfs".into())));
        assert_eq!((fuse("fuse.mergerfs"), of(Ok(FUSE), None)), (None, None));
        assert!(!dir.join("state").exists(), "asking creates nothing");
    }

    /// An unreadable type is neither safe nor pseudo: the root, or the crossed mount, is an
    /// error and is not entered.
    #[test]
    fn an_unreadable_filesystem_type_is_an_error_and_is_not_entered() {
        let unreadable = |r: &Option<Reason>| matches!(r, Some(Reason::IoError(m)) if m.contains("filesystem type unreadable"));
        for root in ["/dev", "/proc/version"] {
            let ev = events(root, true, &|_| Err(Errno::IO));
            assert!(matches!(&ev[..], [('e', p, r)] if p == Path::new(root) && unreadable(r)), "{ev:?}");
        }
        // Only the crossed devpts fails.
        let ev = events("/dev", true, &|fd| match fs_magic(fd)? {
            0x1cd1 => Err(Errno::IO),
            m => Ok(m),
        });
        let pts: Vec<_> = ev.iter().filter(|(_, p, _)| p.starts_with("/dev/pts")).collect();
        assert!(matches!(&pts[..], [('e', p, r)] if p == Path::new("/dev/pts") && unreadable(r)), "{pts:?}");
    }

    /// The type is asked for the root and for crossed mounts only, not for every directory.
    #[test]
    fn a_tree_on_one_mount_asks_for_the_type_once() {
        let d = PrivateDir::new("walker-probe");
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/b/f"), b"x").unwrap();
        let n = std::cell::Cell::new(0);
        let ev = events(d.to_str().unwrap(), true, &|fd| {
            n.set(n.get() + 1);
            fs_magic(fd)
        });
        assert_eq!(ev, [('f', d.join("a/b/f"), None)]);
        assert_eq!(n.get(), 1);
    }
}
