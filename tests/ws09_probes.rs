// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Resource probe tests: synthetic /proc and /sys trees (value states, cgroup v1, v2, hybrid and namespaces, kernels without PSI, block stacking and overlapping pools, NFS statistics, oversized files) and a sane-range check on the real host
// Implements: ADR-072
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fixture trees, probe and telemetry-source tests
// Assisted-by: Claude Code (Anthropic) — value-state, overlap, latency-state and NFS endpoint tests
// =============================================================================
//! The probes read only kernel files; every test here builds a synthetic `/proc` and `/sys`
//! under a temporary directory and points the probes at it. Synthetic trees are not
//! real-platform verification. The last test samples the real host and asserts only that
//! values are in sane ranges (the host's state is not known).
//!
//! Every value carries a state: KNOWN, UNLIMITED, UNKNOWN, UNSUPPORTED or ERROR. The tests
//! drive each probe value into each state it can take; "ERROR" is produced by replacing a
//! file with a directory (the read fails with something other than "not found").

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Duration;

use imvscan::governor::kernel::{UNKNOWN_DEVICE_GROUP, domain, storage_domain, unavailable_reason};
use imvscan::governor::telemetry::{CgroupVersion, Latency};
use imvscan::governor::{Capacity, Ceilings, Domain, KernelTelemetry, Reading, ReasonCode, Sample, TelemetrySource, memory_capacity};
use imvscan::platform::cgroup::Cgroup;
use imvscan::platform::psi::Resource;
use imvscan::platform::topology::{self, DeviceClass, MAX_MEMBERS, NET_UNRESOLVED, NetKind, StorageDomain};
use imvscan::platform::{cpus, diskstats, meminfo, mountstats, psi};

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Tree(PrivateDir);

impl Tree {
    fn new(tag: &str) -> Tree {
        let r = PrivateDir::new(tag);
        Tree(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn file(&self, rel: &str, body: &str) {
        let p = self.p(rel);
        let _ = fs::remove_dir(&p);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    fn dir(&self, rel: &str) {
        fs::create_dir_all(self.p(rel)).unwrap();
    }
    fn rm(&self, rel: &str) {
        let p = self.p(rel);
        let _ = fs::remove_file(&p);
        let _ = fs::remove_dir_all(&p);
    }
    /// Replace a file with a directory: reading it fails (EISDIR), which is an ERROR state.
    fn unreadable(&self, rel: &str) {
        self.rm(rel);
        self.dir(rel);
    }
    fn link(&self, rel: &str, target: &str) {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        symlink(target, p).unwrap();
    }
    fn kernel(&self) -> KernelTelemetry {
        KernelTelemetry::with_roots(self.p("proc"), self.p("sys"), self.p("cg"))
    }
    fn cgroup(&self) -> Cgroup {
        match Cgroup::locate(&self.p("proc"), &self.p("cg")) {
            Reading::Known(c) => c,
            other => panic!("cgroup not located: {other:?}"),
        }
    }
}

const PSI_FULL: &str = "some avg10=2.50 avg60=1.00 avg300=0.50 total=1000\nfull avg10=1.25 avg60=0.00 avg300=0.00 total=10\n";
const MEMINFO: &str =
    "MemTotal:       8000000 kB\nMemFree:        1000000 kB\nMemAvailable:   6000000 kB\nSwapTotal:      1000 kB\nSwapFree:       600 kB\n";
const SELF_IO: &str = "rchar: 10\nwchar: 0\nsyscr: 1\nsyscw: 0\nread_bytes: 8192\nwrite_bytes: 0\ncancelled_write_bytes: 0\n";

/// A host with CPUs, PSI, meminfo, vmstat and /proc/self/io; the cgroup part is added per test.
fn proc_host(t: &Tree) {
    for r in ["cpu", "memory", "io"] {
        t.file(&format!("proc/pressure/{r}"), PSI_FULL);
    }
    t.file("proc/meminfo", MEMINFO);
    t.file("proc/vmstat", "pswpin 10\npswpout 20\n");
    t.file("proc/self/io", SELF_IO);
    t.file("proc/self/status", "Name:\tx\nCpus_allowed_list:\t0-3\n");
    t.file("sys/devices/system/cpu/online", "0-7\n");
}

/// cgroup v2: /app.slice (memory limit 1000000) / scan.service (memory.high 800000, cpu.max 0.5).
fn v2_tree(t: &Tree) {
    t.file("proc/self/cgroup", "0::/app.slice/scan.service\n");
    t.file("cg/cgroup.controllers", "cpu io memory\n");
    t.file("cg/app.slice/cgroup.controllers", "cpu io memory\n");
    t.file("cg/app.slice/cgroup.type", "domain\n");
    t.file("cg/app.slice/memory.max", "1000000\n");
    t.file("cg/app.slice/memory.high", "max\n");
    t.file("cg/app.slice/memory.current", "400000\n");
    t.file("cg/app.slice/cpu.max", "max 100000\n");
    t.file("cg/app.slice/scan.service/cgroup.controllers", "cpu io memory\n");
    t.file("cg/app.slice/scan.service/cgroup.type", "domain\n");
    t.file("cg/app.slice/scan.service/memory.max", "max\n");
    t.file("cg/app.slice/scan.service/memory.high", "800000\n");
    t.file("cg/app.slice/scan.service/memory.current", "100\n");
    t.file("cg/app.slice/scan.service/memory.swap.max", "max\n");
    t.file("cg/app.slice/scan.service/memory.swap.current", "0\n");
    t.file("cg/app.slice/memory.swap.max", "5000\n");
    t.file("cg/app.slice/scan.service/cpu.max", "50000 100000\n");
    t.file("cg/app.slice/scan.service/io.stat", "8:0 rbytes=4096 wbytes=0 rios=1 wios=0 dbytes=0 dios=0\n");
    t.file("cg/app.slice/scan.service/io.pressure", PSI_FULL);
    t.file("cg/app.slice/scan.service/cpu.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
}

#[test]
fn cgroup_v2_effective_limits_and_every_state() {
    let t = Tree::new("v2");
    proc_host(&t);
    v2_tree(&t);
    let c = t.cgroup();
    assert_eq!(c.version(), imvscan::platform::cgroup::Version::V2);
    // KNOWN and UNLIMITED.
    assert_eq!(c.memory_max(), Reading::Known(1_000_000), "the parent's hard limit binds");
    assert_eq!(c.memory_high(), Reading::Known(800_000), "the throttling threshold is kept apart");
    assert_eq!(c.memory_current(), Reading::Known(100));
    assert_eq!(c.memory_headroom(), Reading::Known(600_000), "parent: 1000000 - 400000");
    assert_eq!(c.cpu_quota_millicpus(), Reading::Known(500));
    assert_eq!(c.swap_max(), Reading::Known(5000));
    assert_eq!(c.swap_current(), Reading::Known(0));
    assert_eq!(c.io_stat().map(|v| (v.len(), v[0].rbytes)), Reading::Known((1, 4096)));
    assert_eq!(c.pressure(Resource::Io).map(|p| p.some.avg10), Reading::Known(250));
    assert_eq!(c.pressure(Resource::Memory), Reading::Unsupported, "file absent");

    let s = t.kernel().sample();
    assert_eq!(s.memory.cgroup_headroom_bytes, Reading::Known(600_000));
    assert_eq!((s.memory.total_bytes, s.memory.available_bytes), (Reading::Known(8_000_000 * 1024), Reading::Known(6_000_000 * 1024)));
    assert_eq!(s.cpu.pressure.host.map(|p| (p.some.avg10, p.full.map(|f| f.avg10))), Reading::Known((250, Reading::Known(125))));
    assert_eq!(s.cpu.pressure.cgroup.map(|p| p.full), Reading::Known(Reading::Unsupported), "cgroup CPU without full");
    assert_eq!((s.cpu.online, s.cpu.affinity, s.cpu.quota_millicpus), (Reading::Known(8), Reading::Known(4), Reading::Known(500)));
    assert_eq!(s.io.own_read_bytes, Reading::Known(8192));
    assert_eq!(s.io.cgroup_read_bytes, Reading::Known(4096));
    assert_eq!(s.swap.used_bytes, Reading::Known(400 * 1024));
    assert_eq!(s.cgroup.version, Reading::Known(CgroupVersion::V2));
    assert!(s.sufficient(), "{:?}", s.missing_detail());
    assert_eq!(memory_capacity(&s, &Ceilings::default()), Capacity::Measured { value: 600_000 });

    // UNLIMITED only by the kernel's statement: memory not enabled at the parent level.
    t.file("cg/app.slice/cgroup.controllers", "cpu io\n");
    assert_eq!(c.memory_max(), Reading::Unlimited);
    assert_eq!(c.memory_headroom(), Reading::Unlimited);
    t.file("cg/app.slice/cgroup.controllers", "cpu io memory\n");

    // ERROR: the parent's limit cannot be read.
    t.unreadable("cg/app.slice/memory.max");
    assert_eq!((c.memory_max(), c.memory_headroom()), (Reading::Error, Reading::Error));
    assert_eq!(c.memory_high(), Reading::Known(800_000), "other values are unaffected");
    // ERROR: the limit file is missing although the controller is enabled.
    t.rm("cg/app.slice/memory.max");
    assert_eq!(c.memory_max(), Reading::Error, "absent under an enabled controller is an error, never 'no limit'");
    t.file("cg/app.slice/memory.max", "1000000\n");
    t.file("cg/app.slice/memory.current", "garbage\n");
    assert_eq!((c.memory_max(), c.memory_headroom()), (Reading::Known(1_000_000), Reading::Error));
    t.file("cg/app.slice/memory.current", "400000\n");
    t.unreadable("cg/app.slice/cgroup.controllers");
    assert_eq!((c.memory_max(), c.cpu_quota_millicpus()), (Reading::Error, Reading::Error), "controllers unknown at a level");
    t.file("cg/app.slice/cgroup.controllers", "cpu io memory\n");
    t.unreadable("cg/app.slice/scan.service/cpu.max");
    assert_eq!(c.cpu_quota_millicpus(), Reading::Error);
    t.file("cg/app.slice/scan.service/cpu.max", "50000 100000\n");
    t.unreadable("cg/app.slice/scan.service/io.stat");
    assert_eq!(c.io_stat(), Reading::Error);
    t.file("cg/app.slice/scan.service/io.stat", "8:0 rbytes=1 wbytes=0 rios=1 wios=0\n");
    // UNSUPPORTED: no swap accounting.
    t.rm("cg/app.slice/scan.service/memory.swap.max");
    t.rm("cg/app.slice/scan.service/memory.swap.current");
    assert_eq!((c.swap_max(), c.swap_current()), (Reading::Unsupported, Reading::Unsupported));
    // UNSUPPORTED: io controller not enabled at the own level.
    t.file("cg/app.slice/scan.service/cgroup.controllers", "cpu memory\n");
    assert_eq!(c.io_stat(), Reading::Unsupported);
    t.file("cg/app.slice/scan.service/cgroup.controllers", "cpu io memory\n");

    // UNKNOWN: the own cgroup directory is not visible (container without a namespace view).
    t.file("proc/self/cgroup", "0::/elsewhere\n");
    let hidden = t.cgroup();
    for r in [hidden.memory_max(), hidden.memory_high(), hidden.memory_headroom(), hidden.cpu_quota_millicpus(), hidden.memory_current()] {
        assert_eq!(r, Reading::Unknown);
    }
    let s = t.kernel().sample();
    assert_eq!(s.missing(), vec!["cpu_quota", "memory_max", "memory_high", "memory_headroom"]);
    assert_eq!(unavailable_reason(&s), Some(ReasonCode::TelemetryUnavailable));

    // UNKNOWN: a cgroup namespace; the visible root is itself a non-root cgroup, ancestors hidden.
    t.file("proc/self/cgroup", "0::/\n");
    t.file("cg/cgroup.type", "domain\n");
    t.file("cg/memory.max", "max\n");
    t.file("cg/memory.high", "max\n");
    t.file("cg/memory.current", "1\n");
    t.file("cg/cpu.max", "max 100000\n");
    let ns = t.cgroup();
    assert_eq!((ns.memory_max(), ns.memory_headroom()), (Reading::Unknown, Reading::Unknown), "a limit above may bind");
    t.file("cg/memory.max", "x\n");
    assert_eq!(ns.memory_max(), Reading::Error, "an error at a visible level is more severe than unknown");
    t.rm("cg/cgroup.type");

    // UNSUPPORTED: a kernel without cgroups; ERROR: an unreadable or malformed membership.
    t.rm("proc/self/cgroup");
    assert_eq!(Cgroup::locate(&t.p("proc"), &t.p("cg")), Reading::Unsupported);
    let s = t.kernel().sample();
    assert_eq!(s.memory.cgroup_max_bytes, Reading::Unsupported);
    assert!(s.missing().contains(&"memory_max"), "unsupported is not unlimited");
    t.file("proc/self/cgroup", "0::relative\n");
    assert_eq!(Cgroup::locate(&t.p("proc"), &t.p("cg")), Reading::Error);
    t.unreadable("proc/self/cgroup");
    assert_eq!(Cgroup::locate(&t.p("proc"), &t.p("cg")), Reading::Error);
}

/// Negative test on the kernel source: making a cgroup limit
/// unreadable never raises capacity; it gives the conservative fallback with a reason.
#[test]
fn unreadable_cgroup_limit_cannot_raise_capacity_end_to_end() {
    let t = Tree::new("neg");
    proc_host(&t);
    v2_tree(&t);
    let k = t.kernel();
    let known = memory_capacity(&k.sample(), &Ceilings::default());
    assert_eq!(known, Capacity::Measured { value: 600_000 });
    for broken in ["cg/app.slice/memory.max", "cg/app.slice/memory.current", "cg/app.slice/cgroup.controllers"] {
        let saved = fs::read_to_string(t.p(broken)).unwrap();
        t.unreadable(broken);
        let s = k.sample();
        let c = memory_capacity(&s, &Ceilings::default());
        assert_eq!(c, Capacity::Fallback { reason: ReasonCode::TelemetryUnavailable }, "{broken}");
        assert!(s.missing_detail().iter().any(|m| m.ends_with("=error")), "visible reason: {:?}", s.missing_detail());
        t.file(broken, &saved);
    }
    // The same parent limit, but the memory controller is not attached at all: the kernel
    // states there is no cgroup limit, and MemAvailable binds.
    t.file("proc/self/cgroup", "4:cpu:/x\n");
    t.dir("cg/cpu/x");
    t.file("cg/cpu/release_agent", "\n");
    t.file("cg/cpu/x/cpu.cfs_quota_us", "-1\n");
    t.file("cg/cpu/x/cpu.cfs_period_us", "100000\n");
    let s = k.sample();
    assert_eq!(s.memory.cgroup_max_bytes, Reading::Unlimited);
    assert_eq!(memory_capacity(&s, &Ceilings::default()), Capacity::Measured { value: 6_000_000 * 1024 });
}

#[test]
fn cgroup_v1_hybrid_and_v1_namespace() {
    let t = Tree::new("v1");
    t.file("proc/self/cgroup", "11:memory:/svc\n4:cpu,cpuacct:/svc\n1:name=systemd:/svc\n");
    t.file("cg/memory/release_agent", "\n");
    t.file("cg/memory/memory.limit_in_bytes", "9223372036854771712\n");
    t.file("cg/memory/svc/memory.limit_in_bytes", "2000000\n");
    t.file("cg/memory/svc/memory.usage_in_bytes", "500000\n");
    t.file("cg/cpu,cpuacct/release_agent", "\n");
    t.file("cg/cpu,cpuacct/svc/cpu.cfs_quota_us", "-1\n");
    t.file("cg/cpu,cpuacct/svc/cpu.cfs_period_us", "100000\n");
    let c = t.cgroup();
    assert_eq!(c.version(), imvscan::platform::cgroup::Version::V1);
    assert_eq!(c.cpu_quota_millicpus(), Reading::Unlimited, "-1: the kernel's no-quota");
    assert_eq!((c.memory_max(), c.memory_current()), (Reading::Known(2_000_000), Reading::Known(500_000)));
    assert_eq!(c.memory_headroom(), Reading::Known(1_500_000));
    assert_eq!(c.memory_high(), Reading::Unsupported, "v1 has no throttling threshold");
    assert_eq!(c.memory_hierarchy(), Reading::Known(imvscan::platform::cgroup::Version::V1));
    assert_eq!((c.swap_max(), c.io_stat(), c.pressure(Resource::Io)), (Reading::Unsupported, Reading::Unsupported, Reading::Unsupported));
    t.file("cg/cpu,cpuacct/svc/cpu.cfs_quota_us", "150000\n");
    assert_eq!(c.cpu_quota_millicpus(), Reading::Known(1500));
    t.file("cg/memory/svc/memory.limit_in_bytes", "9223372036854771712\n");
    assert_eq!(c.memory_headroom(), Reading::Unlimited, "page-counter maximum = unlimited");
    t.unreadable("cg/memory/svc/memory.usage_in_bytes");
    assert_eq!(c.memory_current(), Reading::Error);
    t.file("cg/memory/svc/memory.usage_in_bytes", "500000\n");
    t.file("cg/cpu,cpuacct/svc/cpu.cfs_period_us", "0\n");
    assert_eq!(c.cpu_quota_millicpus(), Reading::Error, "a zero period is malformed");

    // A v1 memory controller: memory_high UNSUPPORTED does not make the sample insufficient.
    proc_host(&t);
    let s = t.kernel().sample();
    assert_eq!(s.memory.cgroup_high_bytes, Reading::Unsupported);
    assert!(!s.missing().contains(&"memory_high"), "{:?}", s.missing_detail());

    // v1 namespace: the visible root is not the hierarchy's root (no release_agent).
    t.file("proc/self/cgroup", "11:memory:/\n");
    t.rm("cg/memory/release_agent");
    t.file("cg/memory/memory.limit_in_bytes", "3000000\n");
    t.file("cg/memory/memory.usage_in_bytes", "1\n");
    assert_eq!(t.cgroup().memory_max(), Reading::Unknown, "ancestors above the namespace may bind");

    // Hybrid: memory on v1, everything else on the unified v2 hierarchy.
    t.file("cg/memory/release_agent", "\n");
    t.file("proc/self/cgroup", "11:memory:/svc\n0::/svc\n");
    t.file("cg/unified/cgroup.controllers", "\n");
    t.file("cg/unified/svc/cgroup.controllers", "\n");
    t.file("cg/unified/svc/cgroup.type", "domain\n");
    t.file("cg/unified/svc/io.stat", "8:0 rbytes=1 wbytes=2 rios=3 wios=4\n");
    let h = t.cgroup();
    assert_eq!(h.version(), imvscan::platform::cgroup::Version::Hybrid);
    assert_eq!(h.memory_headroom(), Reading::Unlimited);
    assert_eq!(h.io_stat(), Reading::Unsupported, "io controller not enabled on the unified hierarchy");
    assert_eq!(h.cpu_quota_millicpus(), Reading::Unlimited, "cpu controller attached nowhere");
}

#[test]
fn host_values_in_every_state() {
    let t = Tree::new("host");
    let k = t.kernel();
    // UNSUPPORTED: nothing exists.
    let s = k.sample();
    for r in [s.cpu.pressure.host, s.memory.pressure.host, s.io.pressure.host] {
        assert_eq!(r, Reading::Unsupported);
    }
    assert_eq!((s.cpu.online, s.cpu.affinity), (Reading::Unsupported, Reading::Unsupported));
    assert_eq!(
        (s.memory.total_bytes, s.memory.available_bytes, s.swap.total_bytes),
        (Reading::Unsupported, Reading::Unsupported, Reading::Unsupported)
    );
    assert_eq!((s.io.own_read_bytes, s.swap.pages_in_per_s), (Reading::Unsupported, Reading::Unsupported));
    assert_eq!(unavailable_reason(&s), Some(ReasonCode::TelemetryUnavailable));
    // KNOWN.
    proc_host(&t);
    let s = k.sample();
    assert_eq!(s.memory.pressure.host.map(|p| p.some.avg60), Reading::Known(100));
    assert_eq!(s.swap.total_bytes, Reading::Known(1000 * 1024));
    assert_eq!(s.swap.pages_in_per_s, Reading::Unknown, "UNKNOWN: the first sample has no interval");
    std::thread::sleep(Duration::from_millis(10));
    t.file("proc/vmstat", "pswpin 10\npswpout 20\n");
    let s2 = k.sample();
    assert_eq!((s2.swap.pages_in_per_s, s2.swap.pages_out_per_s), (Reading::Known(0), Reading::Known(0)));
    assert!(s2.quality.interval_ms.is_known() && s2.quality.taken_at_ms >= s.quality.taken_at_ms);
    t.file("proc/vmstat", "pswpin 1\npswpout 20\n");
    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(k.sample().swap.pages_in_per_s, Reading::Error, "counter went backwards");
    // ERROR: unreadable or malformed.
    for f in ["proc/pressure/cpu", "proc/meminfo", "proc/self/io", "proc/self/status", "sys/devices/system/cpu/online"] {
        t.unreadable(f);
    }
    t.file("proc/pressure/memory", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
    let s = k.sample();
    assert_eq!(s.cpu.pressure.host, Reading::Error);
    assert_eq!(s.memory.pressure.host, Reading::Error, "memory pressure without full is malformed");
    assert_eq!((s.memory.total_bytes, s.memory.available_bytes), (Reading::Error, Reading::Error));
    assert_eq!((s.cpu.online, s.cpu.affinity, s.io.own_read_bytes), (Reading::Error, Reading::Error, Reading::Error));
    // A host CPU file without `full` (kernel before 5.13): full = 0, still a usable signal.
    t.rm("proc/pressure/cpu");
    t.file("proc/pressure/cpu", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
    assert_eq!(k.sample().cpu.pressure.host.map(|p| p.full), Reading::Known(Reading::Known(Default::default())));
    // PSI disabled at boot reads EOPNOTSUPP (UNSUPPORTED, unit-tested in platform::reading);
    // a kernel without MemAvailable leaves that field UNSUPPORTED, never estimated.
    t.rm("proc/meminfo");
    t.file("proc/meminfo", "MemTotal: 1000 kB\nMemFree: 900 kB\n");
    let s = k.sample();
    assert_eq!((s.memory.total_bytes, s.memory.available_bytes), (Reading::Known(1_024_000), Reading::Unsupported));
    assert!(s.missing().contains(&"memory_available"));
    assert_eq!(psi::read_host(&t.p("proc"), Resource::Io), Reading::Known(psi::parse(PSI_FULL).unwrap()));
    assert_eq!(cpus::read_online(&t.p("nowhere")), Reading::Unsupported);
}

#[test]
fn oversized_kernel_files_are_errors_never_truncated() {
    let t = Tree::new("huge");
    let mut big = String::from(MEMINFO);
    big.push_str(&"Filler:      1 kB\n".repeat(meminfo::MEMINFO_CAP / 16));
    t.file("proc/meminfo", &big);
    assert_eq!(meminfo::read(&t.p("proc")).total_bytes, Reading::Error);
    let line = "8 0 sda 1 2 3 4 5 6 7 8 9 10 11\n";
    t.file("proc/diskstats", &line.repeat(diskstats::DISKSTATS_CAP / line.len() + 1));
    assert_eq!(diskstats::read(&t.p("proc")), Reading::Error);
    let m = "1 0 8:1 / /x rw - ext4 /dev/sda1 rw\n";
    t.file("proc/self/mountinfo", &m.repeat(topology::MOUNTINFO_CAP / m.len() + 1));
    assert_eq!(topology::read_mounts(&t.p("proc")), None);
    let ms = "device x mounted on /x with fstype ext4\n";
    t.file("proc/self/mountstats", &ms.repeat(mountstats::MOUNTSTATS_CAP / ms.len() + 1));
    assert_eq!(mountstats::read(&t.p("proc")), Reading::Error);
    t.file("proc/self/cgroup", &format!("0::/{}\n", "a".repeat(20_000)));
    assert_eq!(Cgroup::locate(&t.p("proc"), &t.p("cg")), Reading::Error);
}

/// A sysfs tree: sda (HDD, partitions 1 and 2), dm-0 on sda2, nvme0n1 (NVMe), sdb (SSD),
/// md0 (RAID1 of nvme0n1 and sdb), dm-50 (spanning sda2 and sdb: overlaps md0 on sdb),
/// vda (virtio), loop0, and dm-1 → dm-2 → ... too deep.
fn sys_tree(t: &Tree) {
    let disk = |dev: &str, path: &str, rot: Option<&str>| {
        t.dir(&format!("sys/{path}"));
        t.file(&format!("sys/{path}/dev"), &format!("{dev}\n"));
        if let Some(r) = rot {
            t.file(&format!("sys/{path}/queue/rotational"), &format!("{r}\n"));
        }
        t.link(&format!("sys/dev/block/{dev}"), &format!("../../{path}"));
        let name = path.rsplit('/').next().unwrap();
        t.link(&format!("sys/class/block/{name}"), &format!("../../{path}"));
    };
    let part = |dev: &str, path: &str| {
        disk(dev, path, None);
        t.file(&format!("sys/{path}/partition"), "1\n");
    };
    let stacked = |dev: &str, name: &str, kind: &str, slaves: &[&str]| {
        let path = format!("devices/virtual/block/{name}");
        disk(dev, &path, Some("0"));
        t.dir(&format!("sys/{path}/{kind}"));
        t.dir(&format!("sys/{path}/slaves"));
        for s in slaves {
            t.dir(&format!("sys/{path}/slaves/{s}"));
        }
    };
    disk("8:0", "devices/pci0/host0/block/sda", Some("1"));
    part("8:1", "devices/pci0/host0/block/sda/sda1");
    part("8:2", "devices/pci0/host0/block/sda/sda2");
    stacked("252:0", "dm-0", "dm", &["sda2"]);
    disk("259:0", "devices/pci0/nvme/nvme0/nvme0n1", Some("0"));
    disk("8:16", "devices/pci0/host1/block/sdb", Some("0"));
    stacked("9:0", "md0", "md", &["nvme0n1", "sdb"]);
    stacked("252:50", "dm-50", "dm", &["sda2", "sdb"]);
    disk("253:0", "devices/pci0/virtio1/block/vda", Some("1"));
    disk("7:0", "devices/virtual/block/loop0", Some("0"));
    for i in 1..=(topology::MAX_STACK + 2) {
        stacked(&format!("252:{i}"), &format!("dm-{i}"), "dm", &[&format!("dm-{}", i + 1)]);
    }
    stacked("252:99", "dm-99", "dm", &[]);
}

const MOUNTS: &str = "\
30 1 252:0 / / rw - ext4 /dev/mapper/vg-root rw\n\
31 30 8:1 / /boot rw - ext4 /dev/sda1 rw\n\
32 30 9:0 / /data rw - xfs /dev/md0 rw\n\
33 30 259:0 / /fast rw - ext4 /dev/nvme0n1 rw\n\
34 30 253:0 / /vm rw - ext4 /dev/vda rw\n\
35 30 7:0 / /snap rw - squashfs /dev/loop0 ro\n\
36 30 252:1 / /deep rw - ext4 /dev/dm-1 rw\n\
37 30 252:99 / /empty rw - ext4 /dev/dm-99 rw\n\
38 30 0:60 / /mnt/nfs rw - nfs4 fs1:/export rw\n\
39 30 0:61 / /mnt/sshfs rw - fuse.sshfs user@fs2:/home rw\n\
40 30 0:62 / /ram rw - tmpfs tmpfs rw\n\
41 30 8:7 / /gone rw - ext4 /dev/sda7 rw\n\
42 30 252:50 / /span rw - ext4 /dev/dm-50 rw\n\
43 30 0:63 / /mnt/smb rw - cifs //fs3/share rw\n";

#[test]
fn scan_roots_map_to_devices_pools_endpoints_or_unknown() {
    let t = Tree::new("topo");
    sys_tree(&t);
    let mounts = topology::parse_mountinfo(MOUNTS).unwrap();
    let sys = t.p("sys");
    let d = |p: &str| topology::domain_for(&mounts, Path::new(p), None, &sys);
    let dev = |p: &str| match d(p) {
        StorageDomain::Device { key, class, disks } => (key, class, disks.len()),
        other => panic!("{p}: {other:?}"),
    };
    assert_eq!(dev("/home/u"), ("blk-8-0".into(), DeviceClass::Hdd, 1), "LVM on a partition → whole disk");
    assert_eq!(dev("/boot"), ("blk-8-0".into(), DeviceClass::Hdd, 1), "same disk, same group");
    assert_eq!(dev("/data/x"), ("pool-8-16_259-0".into(), DeviceClass::Unknown, 2), "RAID over NVMe + SSD: pool, mixed class");
    assert_eq!(dev("/span"), ("pool-8-0_8-16".into(), DeviceClass::Unknown, 2), "a pool overlapping md0 on sdb");
    assert_eq!(dev("/fast"), ("blk-259-0".into(), DeviceClass::Nvme, 1));
    assert_eq!(dev("/vm"), ("blk-253-0".into(), DeviceClass::Virtual, 1));
    for p in ["/snap", "/deep", "/empty", "/ram", "/gone"] {
        assert!(matches!(d(p), StorageDomain::Unknown { .. }), "{p}: {:?}", d(p));
        assert_eq!(domain(&d(p)), Domain::DeviceGroup(UNKNOWN_DEVICE_GROUP.into()));
    }
    assert!(matches!(d("/mnt/nfs/a"), StorageDomain::Network { kind: NetKind::Nfs, ref key } if key != NET_UNRESOLVED));
    assert_eq!(d("/mnt/sshfs"), StorageDomain::Network { key: NET_UNRESOLVED.into(), kind: NetKind::Other });
    assert!(matches!(topology::domain_for(&mounts, Path::new("/boot"), Some((8, 2)), &sys), StorageDomain::Unknown { .. }));
}

fn stats(n: u64, f: u64) -> String {
    format!(
        "8 0 sda {r} 0 {s} {ms} 0 0 0 0 {f} {tk} {ms}\n8 16 sdb {r} 0 {s} {ms} 0 0 0 0 2 {tk} {ms}\n259 0 nvme0n1 {r} 0 {s} {ms} 0 0 0 0 1 {tk} {ms}\n",
        r = n * 100,
        s = n * 800,
        ms = n * 200,
        tk = n * 300
    )
}

#[test]
fn disk_latency_states_known_idle_unknown_error_unsupported() {
    let t = Tree::new("disk");
    sys_tree(&t);
    proc_host(&t);
    let mounts = topology::parse_mountinfo(MOUNTS).unwrap();
    let pool = topology::domain_for(&mounts, Path::new("/data"), None, &t.p("sys"));
    let hdd = topology::domain_for(&mounts, Path::new("/"), None, &t.p("sys"));
    let k = t.kernel().watch(&pool).watch(&hdd).watch(&StorageDomain::Unknown { why: "x" });
    // UNSUPPORTED: no diskstats file.
    let s0 = k.sample();
    assert_eq!(s0.groups[0].io.inflight, Reading::Unsupported);
    t.file("proc/diskstats", &stats(1, 3));
    let s1 = k.sample();
    assert_eq!(s1.groups.len(), 2);
    assert_eq!((s1.groups[0].group.as_str(), s1.groups[0].io.inflight), ("pool-8-16_259-0", Reading::Known(3)), "sdb 2 + nvme 1");
    assert_eq!(s1.groups[0].io.latency, Reading::Unknown, "UNKNOWN: no previous counters for an interval");
    assert_eq!((s1.groups[1].group.as_str(), s1.groups[1].io.inflight), ("blk-8-0", Reading::Known(3)));
    std::thread::sleep(Duration::from_millis(20));
    t.file("proc/diskstats", &stats(2, 5));
    let s2 = k.sample();
    assert_eq!(s2.groups[0].io.latency, Reading::Known(Latency::MeanUs(2000)), "KNOWN: 200 ms over 100 reads per member");
    assert!(s2.groups[0].io.read_bytes_per_s.known().is_some_and(|b| *b > 0));
    assert_eq!(s2.groups[1].io.inflight, Reading::Known(5));
    // KNOWN(Idle): nothing completed in the interval, requests still in flight.
    std::thread::sleep(Duration::from_millis(5));
    let s3 = k.sample();
    assert_eq!(s3.groups[0].io.latency, Reading::Known(Latency::Idle), "idle is a measurement, not 'unavailable'");
    assert_eq!(s3.groups[1].io.inflight, Reading::Known(5));
    // ERROR: counters going backwards (device replaced) never give a wrong latency.
    std::thread::sleep(Duration::from_millis(5));
    t.file("proc/diskstats", &stats(1, 0));
    assert_eq!(k.sample().groups[0].io.latency, Reading::Error);
    // UNKNOWN: a member missing from diskstats.
    t.file("proc/diskstats", "8 0 sda 1 0 1 1 0 0 0 0 0 1 1\n");
    let s = k.sample();
    assert_eq!((s.groups[0].io.inflight, s.groups[0].io.latency), (Reading::Unknown, Reading::Unknown));
    assert_eq!(s.groups[1].io.inflight, Reading::Known(0));
    // ERROR: a malformed diskstats.
    t.file("proc/diskstats", "8 0 sda x\n");
    assert_eq!(k.sample().groups[1].io.inflight, Reading::Error);
}

#[test]
fn overlapping_pools_share_disks_counted_once() {
    let t = Tree::new("overlap");
    sys_tree(&t);
    proc_host(&t);
    let mounts = topology::parse_mountinfo(MOUNTS).unwrap();
    let md = topology::domain_for(&mounts, Path::new("/data"), None, &t.p("sys"));
    let span = topology::domain_for(&mounts, Path::new("/span"), None, &t.p("sys"));
    t.file("proc/diskstats", &stats(1, 3));
    let k = t.kernel().watch(&md).watch(&span);
    let s = k.sample();
    let ids: Vec<(u32, u32)> = s.disks.iter().map(|d| (d.major, d.minor)).collect();
    assert_eq!(ids, vec![(8, 16), (259, 0), (8, 0)], "three physical disks, sdb once although both pools contain it");
    assert_eq!(s.groups.iter().map(|g| g.disks.clone()).collect::<Vec<_>>(), vec![vec![(8, 16), (259, 0)], vec![(8, 0), (8, 16)]]);
    let by_disk: u64 = s.disks.iter().filter_map(|d| d.io.inflight.known().copied()).sum();
    let by_group: u64 = s.groups.iter().filter_map(|g| g.io.inflight.known().copied()).sum();
    assert_eq!(by_disk, 3 + 2 + 1, "sda 3 + sdb 2 + nvme 1: each disk once");
    assert_eq!(by_group, (2 + 1) + (3 + 2), "adding groups would count sdb twice: totals come from disks");
    // Budgets: the shared disk is never committed twice.
    let mut b = imvscan::governor::DiskBudgets::new();
    for d in &s.disks {
        b.set_capacity((d.major, d.minor), Reading::Known(100));
    }
    assert_eq!(b.commit(&s.groups[0].disks, 70), Ok(()));
    assert_eq!(b.available(&s.groups[1].disks), Reading::Known(30), "span is limited by what md0 left on sdb");
    assert!(b.commit(&s.groups[1].disks, 31).is_err());
    assert_eq!(b.total_available(), Reading::Known(30 + 30 + 100));
}

#[test]
fn nfs_endpoint_latency_states_and_smb_unsupported() {
    let t = Tree::new("nfs");
    proc_host(&t);
    let mounts = topology::parse_mountinfo(MOUNTS).unwrap();
    let nfs = topology::domain_for(&mounts, Path::new("/mnt/nfs"), None, &t.p("sys"));
    let smb = topology::domain_for(&mounts, Path::new("/mnt/smb"), None, &t.p("sys"));
    let k = t.kernel().watch(&nfs).watch(&smb);
    assert_eq!(k.sample().endpoints[0].latency, Reading::Unsupported, "UNSUPPORTED: no mountstats file");
    let ms = |ops: u64, trans: u64, to: u64, rtt: u64| {
        format!(
            "device fs1:/export mounted on /mnt/nfs with fstype nfs4 statvers=1.1\n\tper-op statistics\n\t READ: {ops} {trans} {to} 0 0 0 {rtt} {rtt}\n\
             device fs1:/export mounted on /mnt/bind with fstype nfs4 statvers=1.1\n\tper-op statistics\n\t READ: {ops} {trans} {to} 0 0 0 {rtt} {rtt}\n\
             device //fs3/share mounted on /mnt/smb with fstype cifs\n"
        )
    };
    t.file("proc/self/mountstats", &ms(100, 100, 0, 200));
    let s1 = k.sample();
    assert_eq!(s1.endpoints.len(), 2);
    assert_eq!(s1.endpoints[0].kind, NetKind::Nfs);
    assert_eq!(s1.endpoints[0].latency, Reading::Unknown, "UNKNOWN: first sample");
    assert_eq!(s1.endpoints[1].latency, Reading::Unsupported, "SMB: no per-operation statistics");
    std::thread::sleep(Duration::from_millis(5));
    t.file("proc/self/mountstats", &ms(150, 153, 1, 300));
    let s2 = k.sample();
    let e = &s2.endpoints[0];
    assert_eq!(e.latency, Reading::Known(Latency::MeanUs(2000)), "a bind mount of the same export is counted once");
    assert_eq!((e.operations, e.retransmissions, e.timeouts), (Reading::Known(50), Reading::Known(3), Reading::Known(1)));
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(k.sample().endpoints[0].latency, Reading::Known(Latency::Idle));
    std::thread::sleep(Duration::from_millis(5));
    t.file("proc/self/mountstats", &ms(10, 10, 0, 1));
    assert_eq!(k.sample().endpoints[0].latency, Reading::Error, "remount: counters went backwards");
    t.file("proc/self/mountstats", "device //fs3/share mounted on /mnt/smb with fstype cifs\n");
    assert_eq!(k.sample().endpoints[0].latency, Reading::Unknown, "UNKNOWN: the export is not mounted now");
    t.file("proc/self/mountstats", "device x\n");
    assert_eq!(k.sample().endpoints[0].latency, Reading::Error, "ERROR: malformed");
}

/// RS-2: the source's one lock is taken once per sample and never re-entered. Concurrent
/// samplers must all finish; a re-entrant lock would deadlock and fail on the timeout.
#[test]
fn concurrent_samplers_never_deadlock() {
    let t = Tree::new("conc");
    sys_tree(&t);
    proc_host(&t);
    t.file("proc/diskstats", "8 0 sda 1 0 1 1 0 0 0 0 0 1 1\n");
    let mounts = topology::parse_mountinfo(MOUNTS).unwrap();
    let k = std::sync::Arc::new(t.kernel().watch(&topology::domain_for(&mounts, Path::new("/"), None, &t.p("sys"))));
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    for _ in 0..4 {
        let (k, tx) = (k.clone(), tx.clone());
        std::thread::spawn(move || {
            for _ in 0..50 {
                assert_eq!(k.sample().groups.len(), 1);
            }
            let _ = tx.send(());
        });
    }
    for _ in 0..4 {
        rx.recv_timeout(Duration::from_secs(60)).expect("sampler did not finish: lock re-entered or held across samples");
    }
}

/// The real host: only sane ranges are asserted.
#[test]
fn real_host_values_are_in_sane_ranges() {
    use std::os::unix::fs::MetadataExt;
    let st = fs::metadata("/").unwrap().dev();
    let dev = (rustix::fs::major(st), rustix::fs::minor(st));
    let root = storage_domain(Path::new("/"), Some(dev));
    match &root {
        StorageDomain::Device { key, disks, .. } => {
            assert!(key.starts_with("blk-") || key.starts_with("pool-"), "{key}");
            assert!(!disks.is_empty() && disks.len() <= MAX_MEMBERS);
        }
        StorageDomain::Network { key, .. } => assert!(key.starts_with("net-")),
        StorageDomain::Unknown { why } => assert!(!why.is_empty()),
    }
    let k = KernelTelemetry::default().watch(&root);
    let a = k.sample();
    std::thread::sleep(Duration::from_millis(50));
    let b = k.sample();
    let sane = |s: &Sample| {
        for p in [s.cpu.pressure.host, s.memory.pressure.host, s.io.pressure.host].into_iter().filter_map(|p| p.into_known()) {
            assert!(p.some.avg10 <= 10_000 && p.full.known().is_none_or(|f| f.avg10 <= 10_000), "{p:?}");
        }
        if let (Some(t), Some(av)) = (s.memory.total_bytes.known(), s.memory.available_bytes.known()) {
            assert!(*t > 0 && av <= t, "available {av} > total {t}");
        }
        if let (Some(on), Some(aff)) = (s.cpu.online.known(), s.cpu.affinity.known()) {
            assert!(*on > 0 && *aff > 0 && *aff <= 65_536, "online {on}, affinity {aff}");
        }
        assert!(s.groups.len() <= 1);
        for g in &s.groups {
            assert!(g.io.inflight.known().is_none_or(|n| *n < 1 << 20), "{g:?}");
            assert!(!matches!(g.io.latency, Reading::Known(Latency::MeanUs(l)) if l >= 3_600_000_000), "{g:?}");
        }
    };
    sane(&a);
    sane(&b);
    if let (Some(x), Some(y)) = (a.io.own_read_bytes.known(), b.io.own_read_bytes.known()) {
        assert!(y >= x, "own read bytes are cumulative");
    }
    if Path::new("/proc/meminfo").exists() {
        assert!(a.memory.total_bytes.is_known(), "meminfo present but unreadable");
    }
    if Path::new("/proc/self/cgroup").exists() {
        assert_ne!(a.cgroup.version, Reading::Unsupported, "cgroup membership present");
    }
    let disks = diskstats::read(Path::new("/proc")).into_known().unwrap_or_default();
    assert!(disks.len() <= diskstats::MAX_DEVICES);
}
