// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Storage topology probe: bounded parse of /proc/self/mountinfo and mapping of a scan root to its physical device, storage pool or network endpoint via sysfs
// Implements: ADR-072
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — mountinfo parser, sysfs device resolution, domain rules and fixture tests
// =============================================================================
//! Which storage a scan root lives on.
//!
//! 1. **Mount.** `/proc/self/mountinfo` is parsed (bounded). The mount of a path is the
//!    entry with the longest mount point that is a component prefix of the path; among
//!    entries at the same mount point the last one (on top) wins. If the caller knows the
//!    root's device (`st_dev`, from the stat it already made) and it differs from that
//!    entry's device, the result is unknown. The path is used as given (it must be
//!    absolute and already resolved; no syscall is made on it, so a hung network mount
//!    cannot block the probe).
//! 2. **Network filesystem** (by `fstype`): `nfs`/`nfs4` and `cifs`/`smb3`/`smbfs` give an
//!    endpoint keyed by the server named in the mount source (an opaque hash of the server
//!    name, never a path; v3 and v4 mounts of one server share one endpoint). Other network
//!    filesystems, and NFS/SMB sources that cannot be parsed, share the one conservative
//!    endpoint [`NET_UNRESOLVED`].
//! 3. **Block device** (`major` ≠ 0): resolved through `/sys/dev/block/M:m` only. A
//!    partition maps to its whole disk; device-mapper (LVM, dm-crypt, multipath) and md
//!    RAID map to the whole disks listed in `slaves/`, recursively (bounded depth and
//!    member count). One whole disk is a device group; several are a storage pool. Other
//!    virtual block devices (loop, zram, nbd, rbd, bcache) are unknown.
//! 4. **Everything else** (anonymous devices: btrfs, zfs, overlay, tmpfs, fuse; missing
//!    sysfs entries; inconsistent data) is unknown. Unknown is never guessed into a group.
//!
//! The device class (NVMe, SSD, HDD, virtual) is a prior for the controller, read from
//! `queue/rotational` and the device's sysfs path (`nvme`, `virtio`); unreadable or mixed
//! is unknown. A sysfs entry whose presence cannot be determined (an error other than
//! "not found") makes the domain unknown; it is never read as "absent".

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use super::psi::digits;
use super::read_bounded;
use super::reading::{Reading, presence};

/// Byte cap for `/proc/self/mountinfo` (about 150 bytes per mount).
pub const MOUNTINFO_CAP: usize = 4 * 1024 * 1024;
/// Most mounts accepted.
pub const MAX_MOUNTS: usize = 65_536;
/// Deepest block-device stacking followed (dm on md on partition ...).
pub const MAX_STACK: usize = 4;
/// Most whole disks in one storage pool.
pub const MAX_MEMBERS: usize = 16;
/// The endpoint key shared by every network filesystem whose server cannot be named.
pub const NET_UNRESOLVED: &str = "net-unresolved";

const MAX_FIELD: usize = 4096;
const SYSFS_CAP: usize = 256;

/// One mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub major: u32,
    pub minor: u32,
    /// Mount point, octal escapes decoded.
    pub mount_point: PathBuf,
    pub fstype: String,
    /// Mount source (device, `server:/export`, `//server/share`), octal escapes decoded.
    pub source: String,
}

/// The mounts that this process sees. `None`: the table cannot be read.
pub fn own_mounts() -> Option<Vec<Mount>> {
    read_mounts(Path::new("/proc"))
}

/// `/proc/self/mountinfo` under `proc_root`.
pub fn read_mounts(proc_root: &Path) -> Option<Vec<Mount>> {
    parse_mountinfo(&read_bounded(&proc_root.join("self").join("mountinfo"), MOUNTINFO_CAP).ok()?)
}

/// Parse mountinfo: `id parent major:minor root mount_point options [optional...] - fstype
/// source super_options`. Any malformed line makes the whole table unavailable.
pub fn parse_mountinfo(s: &str) -> Option<Vec<Mount>> {
    let mut out = Vec::new();
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        if out.len() == MAX_MOUNTS {
            return None;
        }
        let mut f = line.split(' ');
        digits(f.next()?)?;
        digits(f.next()?)?;
        let (maj, min) = f.next()?.split_once(':')?;
        let (major, minor) = (u32::try_from(digits(maj)?).ok()?, u32::try_from(digits(min)?).ok()?);
        f.next()?; // root within the filesystem
        let mount_point = PathBuf::from(unescape(f.next()?)?);
        if !mount_point.is_absolute() {
            return None;
        }
        f.next()?; // mount options
        // Optional fields up to the separator.
        let mut n = 0;
        loop {
            if f.next()? == "-" {
                break;
            }
            n += 1;
            if n > 16 {
                return None;
            }
        }
        let fstype = f.next()?;
        if fstype.is_empty() || fstype.len() > 64 || !fstype.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let source = unescape(f.next()?)?;
        f.next()?; // super options
        out.push(Mount { major, minor, mount_point, fstype: fstype.to_string(), source });
    }
    Some(out)
}

/// Decode the kernel's `\ooo` escapes (space, tab, newline, backslash).
pub(crate) fn unescape(s: &str) -> Option<String> {
    if s.len() > MAX_FIELD {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            let o = b.get(i + 1..i + 4)?;
            if !o.iter().all(|c| (b'0'..=b'7').contains(c)) {
                return None;
            }
            let v = u32::from(o[0] - b'0') * 64 + u32::from(o[1] - b'0') * 8 + u32::from(o[2] - b'0');
            out.push(u8::try_from(v).ok()?);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The mount `path` is on; `dev` = the path's `(major, minor)` if the caller knows it.
pub fn mount_for<'a>(mounts: &'a [Mount], path: &Path, dev: Option<(u32, u32)>) -> Option<&'a Mount> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return None;
    }
    let mut best: Option<&Mount> = None;
    for m in mounts.iter().filter(|m| path.starts_with(&m.mount_point)) {
        if best.is_none_or(|b| m.mount_point.components().count() >= b.mount_point.components().count()) {
            best = Some(m);
        }
    }
    let m = best?;
    match dev {
        Some(d) if d != (m.major, m.minor) => None,
        _ => Some(m),
    }
}

/// Device class prior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    Nvme,
    Ssd,
    Hdd,
    /// Paravirtual disk (virtio): the physical medium is not visible.
    Virtual,
    Unknown,
}

/// Network filesystem family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetKind {
    Nfs,
    Smb,
    Other,
}

/// One whole disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Disk {
    pub major: u32,
    pub minor: u32,
    pub class: DeviceClass,
}

/// The storage domain of a scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageDomain {
    /// One whole disk (`blk-M-m`) or a pool of several (`pool-M-m_M-m...`), sorted.
    Device { key: String, class: DeviceClass, disks: Vec<Disk> },
    /// A network filesystem endpoint (`net-<hash>` or [`NET_UNRESOLVED`]).
    Network { key: String, kind: NetKind },
    /// Not resolvable from the kernel's tables; the reason is for diagnostics.
    Unknown { why: &'static str },
}

/// The storage domain of `path` (see the module rules). `sys_root` is normally `/sys`.
pub fn domain_for(mounts: &[Mount], path: &Path, dev: Option<(u32, u32)>, sys_root: &Path) -> StorageDomain {
    match mount_for(mounts, path, dev) {
        Some(m) => classify(m, sys_root),
        None => StorageDomain::Unknown { why: "no mount matches the path and its device" },
    }
}

/// The network endpoint of a mount (`key`, family), or `None` for a filesystem that is not
/// a network filesystem. A network source whose server cannot be named gets
/// [`NET_UNRESOLVED`].
pub fn network_endpoint(fstype: &str, source: &str) -> Option<(String, NetKind)> {
    let kind = match fstype {
        "nfs" | "nfs4" => NetKind::Nfs,
        "cifs" | "smb3" | "smbfs" => NetKind::Smb,
        "ceph" | "glusterfs" | "lustre" | "afs" | "coda" => NetKind::Other,
        "fuse.glusterfs" | "fuse.sshfs" | "fuse.cephfs" | "fuse.ceph" | "fuse.s3fs" | "fuse.rclone" => NetKind::Other,
        _ => return None,
    };
    Some((endpoint_key(kind, source).unwrap_or_else(|| NET_UNRESOLVED.to_string()), kind))
}

/// The storage domain of one mount.
pub fn classify(m: &Mount, sys_root: &Path) -> StorageDomain {
    if let Some((key, kind)) = network_endpoint(&m.fstype, &m.source) {
        return StorageDomain::Network { key, kind };
    }
    if m.major == 0 {
        return StorageDomain::Unknown { why: "no block device behind the filesystem (anonymous device)" };
    }
    match resolve_block(sys_root, m.major, m.minor, 0) {
        Ok(set) => device_domain(set),
        Err(why) => StorageDomain::Unknown { why },
    }
}

fn device_domain(set: BTreeSet<Disk>) -> StorageDomain {
    let disks: Vec<Disk> = set.into_iter().collect();
    let first_class = disks.first().map(|d| d.class).unwrap_or(DeviceClass::Unknown);
    let class = if disks.iter().all(|d| d.class == first_class) { first_class } else { DeviceClass::Unknown };
    let ids: Vec<String> = disks.iter().map(|d| format!("{}-{}", d.major, d.minor)).collect();
    let key = if ids.len() == 1 { format!("blk-{}", ids.join("")) } else { format!("pool-{}", ids.join("_")) };
    StorageDomain::Device { key, class, disks }
}

/// `net-<16 hex>` from the server named in an NFS or SMB source; `None` when unnamed.
fn endpoint_key(kind: NetKind, source: &str) -> Option<String> {
    let (family, server) = match kind {
        NetKind::Nfs => {
            let server = if source.starts_with('[') { &source[..=source.find(']')?] } else { source.split_once(':')?.0 };
            ("nfs", server)
        }
        NetKind::Smb => {
            let rest = source.strip_prefix("//")?;
            ("smb", rest.split('/').next()?)
        }
        NetKind::Other => return None,
    };
    if server.is_empty() || server.len() > 255 || server.contains('/') || !server.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(family.as_bytes());
    h.update([0u8]);
    h.update(server.to_ascii_lowercase().as_bytes());
    let d = h.finalize();
    Some(format!("net-{}", d.iter().take(8).map(|b| format!("{b:02x}")).collect::<String>()))
}

/// The whole disks behind block device `maj:min`.
fn resolve_block(sys: &Path, maj: u32, min: u32, depth: usize) -> Result<BTreeSet<Disk>, &'static str> {
    if depth > MAX_STACK {
        return Err("block device stacking deeper than the limit");
    }
    let base = sys.join("dev").join("block").join(format!("{maj}:{min}"));
    let target = std::fs::read_link(&base).map_err(|_| "no sysfs entry for the block device")?;
    let present = |name: &str| match presence(&base.join(name)) {
        Reading::Known(b) => Ok(b),
        _ => Err("unreadable sysfs entry of the block device"),
    };
    if present("partition")? {
        // `<dev>/../dev` is the parent (whole) device: the kernel resolves the link first.
        let (pmaj, pmin) = read_dev(&base.join("..").join("dev")).ok_or("partition without a readable parent device")?;
        if (pmaj, pmin) == (maj, min) {
            return Err("partition is its own parent");
        }
        return resolve_block(sys, pmaj, pmin, depth + 1);
    }
    if present("dm")? || present("md")? {
        let mut set = BTreeSet::new();
        let entries = std::fs::read_dir(base.join("slaves")).map_err(|_| "stacked device without a readable member list")?;
        for (i, e) in entries.enumerate() {
            if i == MAX_MEMBERS {
                return Err("stacked device with too many members");
            }
            let name = e.map_err(|_| "unreadable member list")?.file_name();
            let name = name.to_str().filter(|n| valid_name(n)).ok_or("invalid member name")?;
            let (smaj, smin) =
                read_dev(&sys.join("class").join("block").join(name).join("dev")).ok_or("member without a readable device number")?;
            set.extend(resolve_block(sys, smaj, smin, depth + 1)?);
            if set.len() > MAX_MEMBERS {
                return Err("storage pool with too many disks");
            }
        }
        if set.is_empty() {
            return Err("stacked device without members");
        }
        return Ok(set);
    }
    let comps: Vec<&str> = target.components().filter_map(|c| c.as_os_str().to_str()).collect();
    if comps.contains(&"virtual") {
        return Err("virtual block device (loop, zram, nbd, rbd or similar)");
    }
    let rot = read_small(&base.join("queue").join("rotational"));
    let class = if comps.iter().any(|c| c.starts_with("virtio")) {
        DeviceClass::Virtual
    } else {
        match (rot.as_deref(), comps.contains(&"nvme")) {
            (Some("0"), true) => DeviceClass::Nvme,
            (Some("0"), false) => DeviceClass::Ssd,
            (Some("1"), _) => DeviceClass::Hdd,
            _ => DeviceClass::Unknown,
        }
    };
    Ok(BTreeSet::from([Disk { major: maj, minor: min, class }]))
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n != "." && n != ".." && n.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
}

fn read_small(p: &Path) -> Option<String> {
    let s = read_bounded(p, SYSFS_CAP).ok()?;
    Some(s.trim().to_string())
}

/// A sysfs `dev` file: `"8:0"`.
fn read_dev(p: &Path) -> Option<(u32, u32)> {
    let s = read_small(p)?;
    let (a, b) = s.split_once(':')?;
    Some((u32::try_from(digits(a)?).ok()?, u32::try_from(digits(b)?).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str = "25 30 0:23 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw\n\
30 1 252:0 / / rw,relatime shared:1 - ext4 /dev/mapper/vg-root rw,stripe=128\n\
47 30 8:2 / /boot rw,relatime shared:44 - ext4 /dev/sda2 rw\n\
60 30 0:50 / /mnt/nfs rw,relatime shared:50 - nfs4 fs1.example:/export/a rw,vers=4.2,addr=192.0.2.1\n\
61 30 0:51 / /mnt/nfs3 rw,relatime - nfs fs1.example:/export/b rw,vers=3\n\
62 30 0:52 / /mnt/my\\040share rw,relatime - cifs //Fs1.Example/share rw\n\
63 30 0:53 / /mnt/v6 rw,relatime - nfs [2001:db8::1]:/x rw\n\
64 30 0:54 / /mnt/odd rw,relatime - nfs no-colon rw\n\
65 30 0:55 / /srv rw - btrfs /dev/sdb rw\n\
66 65 0:56 / /srv/ceph rw - ceph 10.0.0.1:6789:/ rw\n";

    #[test]
    fn parses_real_lines_with_escapes_and_optional_fields() {
        let m = parse_mountinfo(REAL).unwrap();
        assert_eq!(m.len(), 10);
        assert_eq!((m[1].major, m[1].minor, m[1].mount_point.as_path()), (252, 0, Path::new("/")));
        assert_eq!(m[5].mount_point, PathBuf::from("/mnt/my share"));
        assert_eq!(m[3].fstype, "nfs4");
        let no_opt = parse_mountinfo("1 0 8:1 / /x rw - ext4 /dev/sda1 rw\n").unwrap();
        assert_eq!(no_opt[0].source, "/dev/sda1");
    }

    #[test]
    fn malformed_truncated_and_hostile_lines_are_unavailable() {
        for bad in [
            "30 1 252:0 / / rw,relatime shared:1 ext4 /dev/x rw\n",
            "30 1 252:0 / / rw - ext4\n",
            "30 1 252 / / rw - ext4 /dev/x rw\n",
            "30 1 252:x / / rw - ext4 /dev/x rw\n",
            "30 1 252:0 / relative rw - ext4 /dev/x rw\n",
            "30 1 252:0 / /a\\04 rw - ext4 /dev/x rw\n",
            "30 1 252:0 / /a\\999 rw - ext4 /dev/x rw\n",
            "30 1 252:0 / /a\\777 rw - ext4 /dev/x rw\n",
            "x 1 252:0 / / rw - ext4 /dev/x rw\n",
            "30 1 252:0 / / rw a b c d e f g h i j k l m n o p q - ext4 /dev/x rw\n",
            "30 1 252:0",
        ] {
            assert_eq!(parse_mountinfo(bad), None, "{bad:?}");
        }
        let long = format!("1 0 8:1 / /{} rw - ext4 /dev/sda1 rw\n", "a".repeat(MAX_FIELD + 1));
        assert_eq!(parse_mountinfo(&long), None);
        let line = "1 0 8:1 / /x rw - ext4 /dev/sda1 rw\n";
        assert_eq!(parse_mountinfo(&line.repeat(MAX_MOUNTS + 1)), None, "mount count capped");
    }

    #[test]
    fn longest_component_prefix_wins_and_device_must_match() {
        let m = parse_mountinfo(REAL).unwrap();
        let at = |p: &str, dev| mount_for(&m, Path::new(p), dev).map(|m| m.mount_point.to_string_lossy().into_owned());
        assert_eq!(at("/boot/grub", None).as_deref(), Some("/boot"));
        assert_eq!(at("/bootstrap", None).as_deref(), Some("/"), "component prefix, not string prefix");
        assert_eq!(at("/srv/ceph/x", None).as_deref(), Some("/srv/ceph"));
        assert_eq!(at("/home", Some((252, 0))).as_deref(), Some("/"));
        assert_eq!(at("/home", Some((8, 2))), None, "device mismatch is unknown, never guessed");
        assert_eq!(at("relative", None), None);
        assert_eq!(at("/boot/../etc", None), None);
        let stacked = parse_mountinfo("1 0 8:1 / /x rw - ext4 /dev/sda1 rw\n2 1 8:2 / /x rw - ext4 /dev/sda2 rw\n").unwrap();
        assert_eq!(mount_for(&stacked, Path::new("/x/y"), None).map(|m| m.minor), Some(2), "top of a stacked mount point");
    }

    #[test]
    fn network_endpoints_are_keyed_by_server_and_opaque() {
        let m = parse_mountinfo(REAL).unwrap();
        let sys = Path::new("/nonexistent-sys");
        let d = |p: &str| domain_for(&m, Path::new(p), None, sys);
        let (StorageDomain::Network { key: k4, kind: NetKind::Nfs }, StorageDomain::Network { key: k3, .. }) =
            (d("/mnt/nfs/a"), d("/mnt/nfs3"))
        else {
            panic!("nfs not detected")
        };
        assert_eq!(k4, k3, "v3 and v4 mounts of one server share one endpoint");
        assert!(k4.starts_with("net-") && k4.len() == 20 && !k4.contains("fs1"), "opaque: {k4}");
        let StorageDomain::Network { key: smb, kind: NetKind::Smb } = d("/mnt/my share/x") else { panic!("smb not detected") };
        assert_ne!(smb, k4, "families are distinct");
        assert_eq!(endpoint_key(NetKind::Smb, "//fs1.example/other"), Some(smb), "server name is case-insensitive");
        assert!(matches!(d("/mnt/v6"), StorageDomain::Network { ref key, .. } if key != NET_UNRESOLVED));
        assert_eq!(d("/mnt/odd"), StorageDomain::Network { key: NET_UNRESOLVED.into(), kind: NetKind::Nfs });
        assert_eq!(d("/srv/ceph"), StorageDomain::Network { key: NET_UNRESOLVED.into(), kind: NetKind::Other });
        assert!(matches!(d("/srv/data"), StorageDomain::Unknown { .. }), "btrfs: anonymous device");
        assert!(matches!(d("/boot"), StorageDomain::Unknown { .. }), "no sysfs: unknown");
        for bad in ["", "[::1", ":/x", "a/b:/x"] {
            assert_eq!(endpoint_key(NetKind::Nfs, bad), None, "{bad:?}");
        }
        for bad in ["", "server/share", "///share"] {
            assert_eq!(endpoint_key(NetKind::Smb, bad), None, "{bad:?}");
        }
    }

    #[test]
    fn pool_keys_and_classes() {
        let a = Disk { major: 8, minor: 0, class: DeviceClass::Ssd };
        let b = Disk { major: 8, minor: 16, class: DeviceClass::Hdd };
        assert_eq!(
            device_domain(BTreeSet::from([a])),
            StorageDomain::Device { key: "blk-8-0".into(), class: DeviceClass::Ssd, disks: vec![a] }
        );
        let StorageDomain::Device { key, class, .. } = device_domain(BTreeSet::from([b, a])) else { panic!() };
        assert_eq!((key.as_str(), class), ("pool-8-0_8-16", DeviceClass::Unknown), "sorted; mixed class is unknown");
    }
}
