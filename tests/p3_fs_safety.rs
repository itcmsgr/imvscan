// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Filesystem safety tests: application path trust, symlink-free directory creation and the type-checked open sequence
// Implements: ADR-018, ADR-019, ADR-012, SEC-006
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — path-trust, directory-creation and open-sequence race tests
// Assisted-by: Claude Code (Anthropic) — permission-reach and verify-then-swap regression tests
// =============================================================================
//! Filesystem safety.
//!
//! * Path trust: the rules are tested on injected metadata (every case) and on real
//!   directories with an enforced policy whose trusted owners are chosen by the test
//!   (`[0, me]` stands for "root running as root", `[0]` makes the test user a foreign
//!   owner). The same checks with the real effective uid 0 run only as root: those tests
//!   are `#[ignore]`d and fail if run without root (never a silent pass).
//! * Open sequence: a candidate replaced by a FIFO is never opened for reading. A FIFO
//!   open is observable: a writer blocked in `open(O_WRONLY)` returns as soon as any
//!   reader opens the FIFO.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use imvscan::filesystem::reader::{HashWant, read_candidate};
use imvscan::filesystem::walker::{Candidate, WalkEvent, WalkOptions, walk};
use imvscan::model::Reason;
use imvscan::platform::paths::{ComponentMeta, PathError, Paths, TrustPolicy, Violation};
use imvscan::platform::{DirError, ensure_dir, verify_dir_chain};
use rustix::fs::FileType;
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Tmp(PrivateDir);
impl Tmp {
    fn new(tag: &str) -> Self {
        let p = PrivateDir::new(tag);
        Tmp(p)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    /// A 0755 directory (umask-independent).
    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(&p).unwrap();
        let mut d = p.as_path();
        while d != &*self.0 {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
            d = d.parent().unwrap();
        }
        p
    }
}

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The policy root would apply, with the test user standing in for root.
fn as_root() -> TrustPolicy {
    TrustPolicy::enforced(&[0, me()])
}

fn untrusted(r: Result<(), DirError>) -> (PathBuf, Violation) {
    match r {
        Err(DirError::Untrusted(u)) => (u.component, u.violation),
        other => panic!("expected an untrusted-path refusal, got {other:?}"),
    }
}

fn paths_of(root: &Path) -> Paths {
    // Resolved as the (non-root) test user: no check yet; the tests apply a policy explicitly.
    Paths::resolve(Some(root), false).unwrap()
}

// ---------------------------------------------------------------------------------------------
// 1. Path trust: the rules on injected metadata
// ---------------------------------------------------------------------------------------------

#[test]
fn trust_rules_on_injected_metadata() {
    let dir = |uid, mode| ComponentMeta { file_type: FileType::Directory, uid, mode };
    let root = TrustPolicy::enforced(&[0]);
    // root-owned, not writable by others: accepted as ancestor and as target.
    assert_eq!(root.check(&dir(0, 0o755), false), Ok(()));
    assert_eq!(root.check(&dir(0, 0o700), true), Ok(()));
    // a symlink is refused, whoever owns it and whatever the policy.
    let link = ComponentMeta { file_type: FileType::Symlink, uid: 0, mode: 0o777 };
    assert_eq!(root.check(&link, false), Err(Violation::Symlink));
    assert_eq!(TrustPolicy::unenforced().check(&link, true), Err(Violation::Symlink));
    let file = ComponentMeta { file_type: FileType::RegularFile, uid: 0, mode: 0o644 };
    assert_eq!(root.check(&file, false), Err(Violation::NotDirectory));
    // world- or group-writable without the sticky bit: refused anywhere on the chain.
    assert_eq!(root.check(&dir(0, 0o777), false), Err(Violation::WritableByOthers { mode: 0o777, sticky: false }));
    assert_eq!(root.check(&dir(0, 0o775), false), Err(Violation::WritableByOthers { mode: 0o775, sticky: false }));
    // sticky (/tmp): accepted as an ancestor, never as the application directory itself.
    assert_eq!(root.check(&dir(0, 0o1777), false), Ok(()));
    assert_eq!(root.check(&dir(0, 0o1777), true), Err(Violation::WritableByOthers { mode: 0o1777, sticky: true }));
    // owned by an unprivileged user: refused.
    assert_eq!(root.check(&dir(1000, 0o755), false), Err(Violation::ForeignOwner { uid: 1000 }));
    assert_eq!(root.check(&dir(1000, 0o700), true), Err(Violation::ForeignOwner { uid: 1000 }));
    // not enforced (a non-root user's own tree): only symlinks and non-directories.
    let user = TrustPolicy::unenforced();
    assert_eq!(user.check(&dir(1000, 0o777), true), Ok(()));
    assert_eq!(user.check(&file, true), Err(Violation::NotDirectory));
    // the process policy: enforced exactly when the effective uid is 0.
    assert_eq!(TrustPolicy::for_process().enforce, me() == 0);
    // the refusal names the component, escaped (quotes, control characters, invalid UTF-8).
    let u = imvscan::platform::paths::UntrustedPath { component: PathBuf::from("/srv/x\n\u{1b}[31m"), violation: Violation::Symlink };
    let msg = PathError::Untrusted(u).to_string();
    assert!(msg.contains(r#""/srv/x\n\u{1b}[31m""#), "{msg}");
    assert!(!msg.contains('\n') && !msg.contains('\u{1b}'), "{msg}");
}

// ---------------------------------------------------------------------------------------------
// 2. Path trust on real directories (enforced policy, test user as "root")
// ---------------------------------------------------------------------------------------------

#[test]
fn normal_root_is_accepted_and_created_without_symlinks() {
    let t = Tmp::new("normal");
    let root = t.dir("root");
    let p = paths_of(&root);
    // The chain from / to the temporary directory must itself be trustworthy for this test.
    verify_dir_chain(&t.0, &as_root()).unwrap_or_else(|e| panic!("test environment: temporary directory chain is not trusted: {e}"));
    p.verify(&as_root()).unwrap();
    for d in [&p.db_dir, &p.reports, &p.metrics, &p.signatures, &p.locks, &p.feeds_state] {
        ensure_dir(d, 0o750, &as_root()).unwrap();
        let m = fs::symlink_metadata(d).unwrap();
        assert!(m.is_dir());
        assert_eq!(m.uid(), me());
        assert_eq!(m.mode() & 0o022, 0, "{} created writable by others", d.display());
    }
    // A new intermediate directory gets 0755, the target its own mode (both under the umask).
    let m = fs::metadata(root.join("var")).unwrap().mode() & 0o777;
    assert_eq!(m & !0o755, 0, "{m:o}");
    p.verify(&as_root()).unwrap();
}

/// Non-root use keeps working: a user's own portable root reached through the user's own
/// symlink is used (the ownership and mode rules apply only to root), and what is created
/// below it is created without following symlinks.
#[test]
fn non_root_portable_root_keeps_working() {
    let t = Tmp::new("user");
    let real = t.dir("real");
    let link = t.p("link");
    symlink(&real, &link).unwrap();
    for root in [&real, &link] {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan")).arg("--root").arg(root).args(["metrics", "publish"]).output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    }
    assert!(real.join("var/lib/imvscan/metrics/imvscan.prom").is_file());
    let p = paths_of(&link);
    imvscan::state::Db::open(&p.db_file()).unwrap();
    let m = fs::symlink_metadata(real.join("var/lib/imvscan/db")).unwrap();
    assert!(m.is_dir());
    assert_eq!(m.mode() & 0o777, 0o700);
}

/// ADR-019: the directories of an ordinary user, and nothing but the command line and the environment moves them.
#[test]
fn the_directories_of_a_user_follow_xdg_and_no_setting_moves_them() {
    let t = Tmp::new("xdg");
    let home = t.dir("home");
    let ask = |args: &[&str], env: &[(&str, &str)]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        let o = c.env_clear().env("HOME", &home).envs(env.iter().copied()).args(args).output().unwrap();
        (o.status.code(), serde_json::from_slice::<Value>(&o.stdout).unwrap_or(Value::Null))
    };
    let paths = |args: &[&str], env: &[(&str, &str)]| {
        let (c, v) = ask(&[args, &["paths"]].concat(), env);
        assert_eq!(c, Some(0), "{v}");
        ["mode", "config_file", "db_dir", "locks", "share_feeds"].map(|k| v[k].as_str().unwrap().to_string())
    };
    let own = |rel: &str| home.join(rel).to_str().unwrap().to_string();
    let share = "/usr/share/imvscan/feeds".to_string();
    let user = |config: String, state: String, run: String| {
        let sub = |d: String, rel: &str| format!("{d}/imvscan/{rel}");
        ["user".to_string(), sub(config, "imvscan.toml"), sub(state, "db"), sub(run, "locks"), share.clone()]
    };
    let default = user(own(".config"), own(".local/state"), own(".local/state/imvscan/run"));
    assert_eq!(paths(&["--user"], &[]), default);
    let set = |a, b, c| [("XDG_CONFIG_HOME", a), ("XDG_STATE_HOME", b), ("XDG_RUNTIME_DIR", c)];
    assert_eq!(paths(&["--user"], &set("/x/c", "/x/s", "/x/r")), user("/x/c".into(), "/x/s".into(), "/x/r".into()));
    assert_eq!(paths(&["--user"], &set("c", "../s", "r")), default, "a relative value is no value");
    let root = t.dir("root");
    let portable = paths(&["--user", "--root", root.to_str().unwrap()], &set("/x/c", "/x/s", "/x/r"));
    assert_eq!((portable[0].as_str(), portable[2].as_str()), ("portable", root.join("var/lib/imvscan/db").to_str().unwrap()));
    fs::create_dir_all(home.join(".config/imvscan")).unwrap();
    for setting in ["[paths]\ndb_dir = \"/x\"\n", "[state]\ndir = \"/x\"\n", "db_dir = \"/x\"\n"] {
        fs::write(home.join(".config/imvscan/imvscan.toml"), setting).unwrap();
        assert_eq!(ask(&["--user", "config", "validate"], &[]).0, Some(3), "{setting}");
    }
}

/// Without an option and without a variable: root, and everyone on a server with an installation, uses its directories; another user has
/// own ones. `make test` sets IMVSCAN_ROOT for the other tests, so this one takes it away. The tests of the packages scan as root.
#[test]
fn without_options_the_program_uses_the_installation_or_the_directories_of_its_user() {
    let t = Tmp::new("plain");
    let home = t.dir("home");
    let ask = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan")).env_clear().env("HOME", &home).args(args).output().unwrap();
        (
            o.status.code(),
            serde_json::from_slice::<Value>(&o.stdout).unwrap_or(Value::Null),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let (_, v, e) = ask(&["paths"]);
    if rustix::process::geteuid().is_root() || Path::new("/etc/imvscan").exists() {
        assert_eq!((v["mode"].as_str(), v["db_dir"].as_str()), (Some("system"), Some("/var/lib/imvscan/db")), "{v} {e}");
        eprintln!("NOT EXECUTED: the scan of a user without an installation (root, or /etc/imvscan is there)");
        return;
    }
    assert_eq!((v["mode"].as_str(), v["db_dir"].as_str()), (Some("user"), home.join(".local/state/imvscan/db").to_str()), "{v} {e}");
    fs::write(t.dir("rules").join("x.ndb"), "Test.Plain:0:*:706c61696e2d6d61726b6572\n").unwrap();
    fs::write(t.dir("tree").join("a"), "plain-marker").unwrap();
    let (c, v, e) = ask(&["scan", "--rules", t.p("rules").to_str().unwrap(), t.p("tree").to_str().unwrap()]);
    assert_eq!((c, v["result"].as_str()), (Some(1), Some("DETECTED")), "{v} {e}");
    assert!(home.join(".local/state/imvscan/run/imvscan/locks").is_dir(), "the scan of this user has its own lock: {e}");
}

#[test]
fn symlinked_state_dir_is_refused_before_any_write() {
    let t = Tmp::new("symlink");
    let root = t.dir("root");
    let outside = t.dir("outside");
    t.dir("root/var/lib/imvscan");
    symlink(&outside, root.join("var/lib/imvscan/db")).unwrap();
    let p = paths_of(&root);
    let (c, v) = match p.verify(&as_root()) {
        Err(PathError::Untrusted(u)) => (u.component, u.violation),
        other => panic!("{other:?}"),
    };
    assert_eq!((c.as_path(), v), (root.join("var/lib/imvscan/db").as_path(), Violation::Symlink));
    // Creation refuses it too, and creates nothing through it.
    let (c, v) = untrusted(ensure_dir(&p.db_dir, 0o700, &as_root()).map(drop));
    assert_eq!((c, v), (root.join("var/lib/imvscan/db"), Violation::Symlink));
    let (c, _) = untrusted(ensure_dir(&p.db_dir.join("sub"), 0o700, &as_root()).map(drop));
    assert_eq!(c, root.join("var/lib/imvscan/db"));
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "nothing may be created through the symlink");
    // A symlink as the portable root itself, or above it, is refused as well.
    let link_root = t.p("link-root");
    symlink(&root, &link_root).unwrap();
    let (c, v) = untrusted(verify_dir_chain(&link_root.join("var/lib/imvscan/reports"), &as_root()));
    assert_eq!((c, v), (link_root, Violation::Symlink));
    // `..` is refused, never resolved.
    let (_, v) = untrusted(verify_dir_chain(&root.join("var/../etc"), &as_root()));
    assert_eq!(v, Violation::ParentComponent);
}

#[test]
fn world_writable_root_is_refused() {
    let t = Tmp::new("ww");
    let root = t.dir("root");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
    let (c, v) = match paths_of(&root).verify(&as_root()) {
        Err(PathError::Untrusted(u)) => (u.component, u.violation),
        other => panic!("{other:?}"),
    };
    assert_eq!((c, v), (root.clone(), Violation::WritableByOthers { mode: 0o777, sticky: false }));
    // Group-writable is refused too.
    fs::set_permissions(&root, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(matches!(paths_of(&root).verify(&as_root()), Err(PathError::Untrusted(_))));
    // A sticky world-writable root (like /tmp) is accepted as an ancestor; the application
    // directories created in it are not writable by others.
    fs::set_permissions(&root, fs::Permissions::from_mode(0o1777)).unwrap();
    let p = paths_of(&root);
    p.verify(&as_root()).unwrap();
    ensure_dir(&p.db_dir, 0o700, &as_root()).unwrap();
    // ... but not as the application directory itself.
    fs::set_permissions(&p.db_dir, fs::Permissions::from_mode(0o1777)).unwrap();
    let (c, v) = untrusted(verify_dir_chain(&p.db_dir, &as_root()));
    assert_eq!((c, v), (p.db_dir.clone(), Violation::WritableByOthers { mode: 0o1777, sticky: true }));
}

#[test]
fn user_owned_root_is_refused_for_root() {
    // With root as the only trusted owner, the test user is an unprivileged foreign owner:
    // exactly the situation of root pointed at a root that a user controls.
    let t = Tmp::new("foreign");
    let root = t.dir("root");
    let (c, v) = match paths_of(&root).verify(&TrustPolicy::enforced(&[0])) {
        Err(PathError::Untrusted(u)) => (u.component, u.violation),
        other => panic!("{other:?}"),
    };
    assert_eq!(v, Violation::ForeignOwner { uid: me() });
    assert!(root.starts_with(&c), "the refused component {} must lie on the root chain {}", c.display(), root.display());
    assert_ne!(me(), 0, "this test needs a non-root user");
}

/// The race: the chain is validated, then a component is replaced by a symlink to a
/// directory outside the tree before the missing directories are created. Creation is
/// descriptor-relative and never follows: it is refused, and nothing appears outside.
#[test]
fn component_swapped_for_symlink_after_validation_is_not_followed() {
    let t = Tmp::new("race");
    let root = t.dir("root");
    let outside = t.dir("outside");
    t.dir("root/var/lib");
    let p = paths_of(&root);
    p.verify(&as_root()).unwrap();
    // Swap after validation.
    fs::rename(root.join("var/lib"), t.p("old-lib")).unwrap();
    symlink(&outside, root.join("var/lib")).unwrap();
    for d in [&p.db_dir, &p.reports, &p.metrics] {
        let (c, v) = untrusted(ensure_dir(d, 0o700, &as_root()).map(drop));
        assert_eq!((c, v), (root.join("var/lib"), Violation::Symlink));
    }
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "a directory was created outside the tree");
}

/// Events of a walk of `root`: (kind, path, reason as JSON).
fn walk_events(root: &Path, cross_mounts: bool) -> Vec<(&'static str, PathBuf, Value)> {
    let mut out = Vec::new();
    walk(&[root.to_path_buf()], WalkOptions { cross_mounts, ..Default::default() }, |ev| {
        out.push(match ev {
            WalkEvent::File(c) => ("file", c.path, Value::Null),
            WalkEvent::Skipped { path, reason, .. } => ("skipped", path, serde_json::to_value(reason).unwrap()),
            WalkEvent::Error { path, reason } => ("error", path, serde_json::to_value(reason).unwrap()),
            WalkEvent::Object(_) | WalkEvent::NotListed { .. } | WalkEvent::FuseEntered(_) => unreachable!("not asked for"),
        });
    });
    out
}

/// `/dev` holds a mounted devpts on hosts and in containers, so this real mount crossing
/// needs no privilege. Crossing mounts never enters it and says why; tmpfs stays in scope.
#[test]
fn crossing_mounts_excludes_pseudo_filesystems_and_keeps_tmpfs() {
    let pts = Path::new("/dev/pts");
    let magic = rustix::fs::statfs(pts).map(|s| s.f_type as u32);
    assert_eq!(magic, Ok(0x1cd1), "NOT_EXECUTED: this test needs a devpts mounted on /dev/pts");

    // Without a tmpfs of its own on /dev/shm that part is not tested.
    let shm = PrivateDir::new_in(Path::new("/dev/shm"), "scope").ok();
    let shm = shm.filter(|d| fs::metadata(d).unwrap().dev() != fs::metadata("/dev").unwrap().dev());
    let probe = shm.as_ref().map(|d| d.join("probe"));
    if let Some(p) = &probe {
        fs::write(p, b"x").unwrap();
    }
    let crossed = walk_events(Path::new("/dev"), true);
    let same_mount = walk_events(Path::new("/dev"), false);
    drop(shm);

    let below: Vec<_> = crossed.iter().filter(|(_, p, _)| p.starts_with(pts) && p != pts).collect();
    assert!(below.is_empty(), "a pseudo filesystem was traversed: {below:?}");
    let at: Vec<_> = crossed.iter().filter(|(_, p, _)| p == pts).collect();
    assert_eq!(at, [&("skipped", pts.to_path_buf(), serde_json::json!({ "pseudo_filesystem": "devpts" }))]);
    if let Some(probe) = probe {
        assert!(crossed.iter().any(|(k, p, _)| *k == "file" && *p == probe), "tmpfs must stay in scope when crossing mounts");
    }
    // Without crossing, the mount is an ordinary other-mount exclusion.
    assert!(same_mount.contains(&("skipped", pts.to_path_buf(), Value::from("other_mount"))));
}

/// The walker itself refuses a root on a pseudo filesystem (directory or file), whatever its
/// caller checked: an error for that root, nothing emitted from it.
#[test]
fn a_root_on_a_pseudo_filesystem_is_an_error_for_the_walker() {
    for root in ["/proc/sys/kernel/random", "/proc/version"] {
        for cross in [false, true] {
            let ev = walk_events(Path::new(root), cross);
            assert_eq!(ev.len(), 1, "{root}: {ev:?}");
            assert_eq!((ev[0].0, ev[0].1.as_path()), ("error", Path::new(root)));
            assert!(ev[0].2["io_error"].as_str().unwrap().contains("pseudo filesystem (proc)"), "{ev:?}");
        }
    }
}

/// Real root: the CLI refuses untrusted roots with exit 3 and names the component. Runs
/// only with effective uid 0 (`cargo test -- --ignored` as root); fails otherwise.
#[test]
#[ignore = "needs effective uid 0 (real root); NOT_EXECUTED as an unprivileged user"]
fn real_root_cli_refuses_untrusted_roots() {
    assert_eq!(me(), 0, "NOT_EXECUTED: this test needs effective uid 0");
    let t = Tmp::new("realroot");
    let run = |root: &Path| {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan")).arg("--root").arg(root).args(["db", "info"]).output().unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    // symlinked state directory
    let a = t.dir("a");
    let out = t.dir("a-out");
    t.dir("a/var/lib/imvscan");
    symlink(&out, a.join("var/lib/imvscan/db")).unwrap();
    let (c, e) = run(&a);
    assert_eq!(c, Some(3), "{e}");
    assert!(e.contains("symbolic link") && e.contains("/var/lib/imvscan/db"), "{e}");
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    // world-writable root
    let b = t.dir("b");
    fs::set_permissions(&b, fs::Permissions::from_mode(0o777)).unwrap();
    let (c, e) = run(&b);
    assert_eq!(c, Some(3), "{e}");
    assert!(e.contains("writable"), "{e}");
    // user-owned root (nobody)
    let u = t.dir("u");
    std::os::unix::fs::chown(&u, Some(65534), None).unwrap();
    let (c, e) = run(&u);
    assert_eq!(c, Some(3), "{e}");
    assert!(e.contains("owned by uid 65534"), "{e}");
    // a normal root
    let n = t.dir("n");
    let (c, e) = run(&n);
    assert_eq!(c, Some(0), "{e}");
}

// ---------------------------------------------------------------------------------------------
// 3. Open sequence: never open a non-regular file for reading
// ---------------------------------------------------------------------------------------------

/// A writer blocked in `open(O_WRONLY)` on `fifo`; `opened` is set once any reader opened it.
struct BlockedWriter {
    fifo: PathBuf,
    opened: Arc<AtomicBool>,
    h: Option<std::thread::JoinHandle<()>>,
}
impl BlockedWriter {
    fn new(fifo: &Path) -> Self {
        let opened = Arc::new(AtomicBool::new(false));
        let (f, o) = (fifo.to_path_buf(), Arc::clone(&opened));
        let h = std::thread::spawn(move || {
            if fs::OpenOptions::new().write(true).open(&f).is_ok() {
                o.store(true, Ordering::SeqCst);
            }
        });
        std::thread::sleep(Duration::from_millis(100));
        BlockedWriter { fifo: fifo.to_path_buf(), opened, h: Some(h) }
    }
    /// True if a reader opened the FIFO (the writer's open returned).
    fn released(&self) -> bool {
        std::thread::sleep(Duration::from_millis(500));
        self.opened.load(Ordering::SeqCst)
    }
}
impl Drop for BlockedWriter {
    fn drop(&mut self) {
        // Release the writer with a reader of our own, then join it.
        use std::os::unix::fs::OpenOptionsExt;
        let _r = fs::OpenOptions::new().read(true).custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32).open(&self.fifo);
        if let Some(h) = self.h.take() {
            let _ = h.join();
        }
    }
}

/// Wait (at most 20 s) until process `pid` holds a descriptor for `target`.
fn wait_for_open_fd(pid: u32, target: &Path) {
    let target = fs::canonicalize(target).unwrap();
    let t0 = std::time::Instant::now();
    while t0.elapsed() < Duration::from_secs(20) {
        if let Ok(rd) = fs::read_dir(format!("/proc/{pid}/fd"))
            && rd.flatten().any(|e| fs::read_link(e.path()).is_ok_and(|l| l == target))
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("process {pid} never opened {}", target.display());
}

fn mkfifo(p: &Path) {
    rustix::fs::mknodat(rustix::fs::CWD, p, FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o644), 0).unwrap();
}

fn candidates(tree: &Path) -> Vec<Candidate> {
    let mut v = Vec::new();
    walk(&[tree.to_path_buf()], WalkOptions::default(), |ev| {
        if let WalkEvent::File(c) = ev {
            v.push(c)
        }
    });
    v
}

#[test]
fn candidate_replaced_by_fifo_is_never_opened() {
    let t = Tmp::new("fifo");
    let tree = t.dir("tree");
    let f = tree.join("victim.bin");
    fs::write(&f, b"regular content").unwrap();
    let cands = candidates(&tree);
    assert_eq!(cands.len(), 1);
    // Between discovery and open: the regular file becomes a FIFO with a waiting writer.
    fs::remove_file(&f).unwrap();
    mkfifo(&f);
    let w = BlockedWriter::new(&f);
    let t0 = std::time::Instant::now();
    let mut body = Vec::new();
    let r = read_candidate(&cands[0], 1 << 20, |_| HashWant::default(), &mut body);
    assert!(t0.elapsed() < Duration::from_secs(2), "the reader blocked");
    assert_eq!(r.err(), Some((Reason::ChangedDuringScan, 0)), "a FIFO is reported as changed and never read");
    assert!(!w.released(), "the FIFO was opened for reading (its blocked writer was released)");
}

#[test]
fn regular_file_still_reads_with_exact_digests() {
    use md5::Digest as _;
    let t = Tmp::new("regular");
    let tree = t.dir("tree");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    fs::write(tree.join("f.bin"), &data).unwrap();
    let cands = candidates(&tree);
    let mut body = Vec::new();
    let all = HashWant { md5: true, sha1: true, sha256: true };
    let o = read_candidate(&cands[0], 1 << 20, |_| all, &mut body).unwrap();
    assert!(o.reasons.is_empty(), "{:?}", o.reasons);
    assert!(o.body_complete);
    assert_eq!(body, data);
    assert_eq!(o.digests.md5, Some(md5::Md5::digest(&data).into()));
    assert_eq!(o.digests.sha1, Some(sha1::Sha1::digest(&data).into()));
    assert_eq!(o.digests.sha256, Some(sha2::Sha256::digest(&data).into()));
}

/// CLI, with the debug-only fault points that pause a worker: the file is replaced by a
/// FIFO (a) after discovery, before the open, and (b) after the `O_PATH` open, before the
/// reopen for reading. In neither case is the FIFO opened; (b) reads the original inode.
#[test]
fn scan_with_file_swapped_for_fifo_reports_changed_and_never_opens_it() {
    if !cfg!(debug_assertions) {
        return; // fault injection (IMVSCAN_FAULT) is compiled out of release builds
    }
    for point in ["worker", "reader_after_opath"] {
        let t = Tmp::new("clififo");
        let tree = t.dir("tree");
        let rules = t.dir("rules");
        fs::write(rules.join("t.ndb"), b"Synthetic.Pattern.1:0:*:494d565343414e2d53594e5448\n").unwrap();
        let f = tree.join("victim.bin");
        fs::write(&f, b"regular content").unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_imvscan"))
            .env("IMVSCAN_FAULT", format!("delay:{point}"))
            .arg("--root")
            .arg(t.p("r"))
            .args(["scan", "--all", "--workers", "1", "--rules"])
            .arg(&rules)
            .arg(&tree)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // The worker pauses 1.5 s at the fault point; swap meanwhile. It has reached the point
        // once the child holds the tree directory (worker) or the file itself (O_PATH) open.
        let held = if point == "worker" { tree.clone() } else { f.clone() };
        wait_for_open_fd(child.id(), &held);
        std::thread::sleep(Duration::from_millis(200));
        fs::remove_file(&f).unwrap();
        mkfifo(&f);
        let w = BlockedWriter::new(&f);
        let o = child.wait_with_output().unwrap();
        let v: Value = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
        assert_eq!(o.status.code(), Some(2), "{point}: {} {v}", String::from_utf8_lossy(&o.stderr));
        let file = &v["files"][0];
        assert!(file["path"].as_str().unwrap().ends_with("victim.bin"), "{point}: {v}");
        assert!(file["reasons"].as_array().unwrap().iter().any(|r| r == "changed_during_scan"), "{point}: {file}");
        assert!(!w.released(), "{point}: the FIFO was opened for reading");
    }
}

// ---------------------------------------------------------------------------------------------
// 4. Permission reach: modes change only on what iMVScan created, never on what existed
// ---------------------------------------------------------------------------------------------

/// Regression: opening the state database made its directory 0700 even when the directory
/// already existed (a repair of a directory iMVScan did not create). An existing directory
/// keeps its mode; a new one is still created private.
#[test]
fn existing_state_dir_keeps_its_mode() {
    let t = Tmp::new("dbmode");
    let root = t.dir("root");
    let p = paths_of(&root);
    let db = t.dir("root/var/lib/imvscan/db");
    fs::set_permissions(&db, fs::Permissions::from_mode(0o750)).unwrap();
    imvscan::state::Db::open(&p.db_file()).unwrap();
    assert_eq!(fs::metadata(&db).unwrap().mode() & 0o7777, 0o750, "an existing state directory was re-moded");
    // A directory the open creates is still private.
    let fresh = t.dir("fresh");
    let pf = paths_of(&fresh);
    imvscan::state::Db::open(&pf.db_file()).unwrap();
    assert_eq!(fs::metadata(&pf.db_dir).unwrap().mode() & 0o7777, 0o700);
}

/// Regression (repair instead of refusal): an existing world-writable state directory was
/// silently re-moded 0700 and used. It is now refused with exit 3, named, and left exactly
/// as it was, for any user (as root the trust policy already refused it, and refuses a
/// group-writable one too).
#[test]
fn writable_existing_state_dir_is_refused_not_repaired() {
    let t = Tmp::new("dbww");
    let root = t.dir("root");
    let db = t.dir("root/var/lib/imvscan/db");
    for mode in [0o777, 0o1777, 0o707] {
        fs::set_permissions(&db, fs::Permissions::from_mode(mode)).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan")).arg("--root").arg(&root).args(["db", "migrate"]).output().unwrap();
        let e = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(3), "{mode:o}: {e}");
        assert!(e.contains("world-writable") && e.contains("var/lib/imvscan/db"), "{mode:o}: {e}");
        assert_eq!(fs::metadata(&db).unwrap().mode() & 0o7777, mode, "the unsafe directory was repaired");
        assert_eq!(fs::read_dir(&db).unwrap().count(), 0, "nothing may be written into it");
    }
}

/// An existing directory owned by another user is refused (visible, exit-3 path for the
/// CLI) and left exactly as it was.
#[test]
fn foreign_existing_dir_is_refused_and_left_unchanged() {
    assert_ne!(me(), 0, "this test needs a non-root user");
    let t = Tmp::new("foreigndir");
    let d = t.dir("app");
    fs::set_permissions(&d, fs::Permissions::from_mode(0o751)).unwrap();
    let before = fs::metadata(&d).unwrap();
    let (c, v) = untrusted(imvscan::platform::ensure_app_dir(&d, 0o700, &TrustPolicy::enforced(&[0])).map(drop));
    assert!(d.starts_with(&c), "{}", c.display());
    assert!(matches!(v, Violation::ForeignOwner { .. }), "{v:?}");
    let after = fs::metadata(&d).unwrap();
    assert_eq!((after.mode(), after.uid(), after.gid()), (before.mode(), before.uid(), before.gid()));
}

/// Mode changes on a tree reach only entries this user owns: a directory owned by someone
/// else (here root's `/etc`, as an entry of the managed directory `/`) is refused before
/// anything is changed, and the refusal is returned to the caller.
#[test]
fn tree_mode_on_a_foreign_directory_is_refused_before_any_change() {
    assert_ne!(me(), 0, "this test needs a non-root user (as root it would be allowed to change /etc)");
    let root = imvscan::platform::ensure_app_dir(Path::new("/"), 0o755, &TrustPolicy::unenforced()).unwrap();
    assert!(!root.created());
    let before = fs::metadata("/etc").unwrap().mode();
    match imvscan::platform::set_tree_mode(&root, std::ffi::OsStr::new("etc"), 0o700, Some(0o600)) {
        Err(DirError::Untrusted(u)) => {
            assert_eq!(u.component, Path::new("/etc"));
            assert!(matches!(u.violation, Violation::Unmanaged { uid: 0, .. }), "{:?}", u.violation);
            assert!(u.to_string().contains("left unchanged"), "{u}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(fs::metadata("/etc").unwrap().mode(), before);
}

/// Real root: an entry owned by another user below a managed tree is refused and keeps its
/// mode and owner, while root's own entries are changed. Runs only with effective uid 0.
#[test]
#[ignore = "needs effective uid 0 (real root); NOT_EXECUTED as an unprivileged user"]
fn real_root_tree_mode_leaves_foreign_entries_unchanged() {
    assert_eq!(me(), 0, "NOT_EXECUTED: this test needs effective uid 0");
    let t = Tmp::new("roottree");
    let base = imvscan::platform::ensure_app_dir(&t.dir("base"), 0o755, &TrustPolicy::for_process()).unwrap();
    let tree = t.dir("base/tree");
    let foreign = t.dir("base/tree/foreign");
    fs::write(tree.join("own"), b"x").unwrap();
    std::os::unix::fs::chown(&foreign, Some(65534), None).unwrap();
    fs::set_permissions(&foreign, fs::Permissions::from_mode(0o755)).unwrap();
    let r = imvscan::platform::set_tree_mode(&base, std::ffi::OsStr::new("tree"), 0o550, Some(0o440));
    assert!(matches!(&r, Err(DirError::Untrusted(u)) if u.component == foreign), "{r:?}");
    let m = fs::metadata(&foreign).unwrap();
    assert_eq!((m.mode() & 0o7777, m.uid()), (0o755, 65534));
    assert_eq!(fs::metadata(tree.join("own")).unwrap().mode() & 0o7777, 0o440);
}

/// The helper of all tests: a name that somebody else created first is refused and left alone.
#[test]
fn a_private_test_directory_is_new_closed_to_others_and_removed() {
    let base = PrivateDir::new("helper");
    assert_eq!(fs::metadata(&base).unwrap().mode() & 0o7777, 0o700);
    let (planted, link) = (base.join("planted"), base.join("link"));
    fs::create_dir(&planted).unwrap();
    fs::write(planted.join("theirs"), b"x").unwrap();
    symlink(&planted, &link).unwrap();
    for taken in [&planted, &link] {
        assert_eq!(PrivateDir::create(taken.clone()).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
    }
    assert!(planted.join("theirs").exists() && link.is_symlink(), "a refused name is not removed");

    let (a, b) = (PrivateDir::new_in(&base, "t").unwrap(), PrivateDir::new_in(&base, "t").unwrap());
    assert_ne!(*a, *b);
    // Removed with read-only content; what a symlink in it points to stays.
    fs::create_dir_all(a.join("sub/closed")).unwrap();
    symlink(&planted, a.join("sub/out")).unwrap();
    for d in ["sub/closed", "sub"] {
        fs::set_permissions(a.join(d), fs::Permissions::from_mode(0o500)).unwrap();
    }
    let gone = a.to_path_buf();
    drop(a);
    assert!(!gone.exists() && planted.join("theirs").exists() && b.exists());
}
