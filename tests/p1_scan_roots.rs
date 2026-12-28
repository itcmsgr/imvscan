// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Explicit scan-root resolution tests: symlink roots resolved once in every mode, dangling and looping roots, no following below a root
// Implements: SEC-005, SEC-006
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — scan-root resolution test implementation with synthetic fixtures
// =============================================================================
//! Explicit scan roots are resolved once, like `find -H`: a symlink root (to a directory or
//! a file) is followed the same way in development (`--rules`) and stateful mode, with or
//! without a trailing slash; nothing below a root is followed; a dangling or looping root
//! is an error for that root, never a clean result. The report keeps the resolved roots in
//! `roots` and, when they differ, the paths as given in `roots_given`.
//! Portable mode, synthetic data; the EICAR test string is assembled at run time.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

/// The EICAR anti-malware test string, assembled at run time so it never appears whole in
/// the repository.
/// One byte stands before it, so the file is not the official test file (tests/eicar_test_file.rs) and
/// a rule that matches it is an ordinary detection.
fn eicar() -> Vec<u8> {
    ["#", r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat().into_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Root(PrivateDir);
impl Root {
    /// A portable root with one local rule (EICAR) in both a generation and a `--rules` directory.
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        // Canonical, so expected paths do not depend on symlinks in the temporary directory.
        let r = Root(r);
        let rule = format!("Test.EICAR:0:*:{}\n", hex(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"));
        r.w("etc/imvscan/rules.d/local.ndb", rule.as_bytes());
        r.w("rules/local.ndb", rule.as_bytes());
        let (c, v, e) = r.run(&["signatures", "compile"]);
        assert_eq!(c, 0, "compile: {e} {v}");
        r
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn link(&self, target: &str, rel: &str) {
        symlink(self.p(target), self.p(rel)).unwrap();
    }
    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        let o =
            Command::new(env!("CARGO_BIN_EXE_imvscan")).env("IMVSCAN_TEST", "1").arg("--root").arg(&self.0).args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), serde_json::from_slice(&o.stdout).unwrap_or(Value::Null), String::from_utf8_lossy(&o.stderr).into())
    }
    /// `scan --all` of `roots` in development (`--rules`) or stateful (generation) mode.
    fn scan(&self, stateful: bool, roots: &[&str]) -> (i32, Value) {
        let rules = self.p("rules");
        let mut a = vec!["scan", "--all", "--format", "json"];
        if !stateful {
            a.extend(["--rules", rules.to_str().unwrap()]);
        }
        a.extend_from_slice(roots);
        let (c, v, e) = self.run(&a);
        assert!(v.is_object(), "no JSON report (exit {c}): {e}");
        (c, v)
    }
}

fn mode(stateful: bool) -> &'static str {
    if stateful { "stateful" } else { "rules-dir" }
}

fn s(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

fn paths(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = v["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap().to_string()).collect();
    out.sort();
    out
}

fn file<'a>(v: &'a Value, suffix: &str) -> &'a Value {
    v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"].as_str().unwrap().ends_with(suffix))
        .unwrap_or_else(|| panic!("no file {suffix}: {v:#}"))
}

#[test]
fn symlink_dir_root_is_followed_once_in_every_mode_with_or_without_slash() {
    let r = Root::new("dirlink");
    r.w("real/eicar.com", &eicar());
    r.w("real/sub/clean.txt", b"clean");
    r.link("real", "x");
    let real = r.p("real");
    let plain = s(&r.p("x"));
    let slash = format!("{plain}/");
    let mut seen = Vec::new();
    for stateful in [false, true] {
        for given in [&plain, &slash] {
            let (code, v) = r.scan(stateful, &[given]);
            let ctx = format!("{} {given}: {v:#}", mode(stateful));
            assert_eq!(code, 1, "{ctx}");
            assert_eq!(v["result"], "DETECTED", "{ctx}");
            assert_eq!(v["counts"]["files_scanned"], 2, "{ctx}");
            assert_eq!(v["counts"]["files_detected"], 1, "{ctx}");
            assert_eq!(file(&v, "/eicar.com")["verdict"], "DETECTED", "{ctx}");
            assert_eq!(file(&v, "/eicar.com")["path"], s(&real.join("eicar.com")), "{ctx}");
            assert_eq!(v["roots"], serde_json::json!([s(&real)]), "resolved root: {ctx}");
            assert_eq!(v["roots_given"], serde_json::json!([given]), "given root: {ctx}");
            let c = &v["counts"];
            let key = ["files_discovered", "files_scanned", "files_skipped", "files_error", "files_detected"].map(|k| c[k].clone());
            seen.push((code, key, paths(&v)));
        }
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "same result in every mode and spelling: {seen:#?}");
}

#[test]
fn symlink_file_root_is_followed_once_in_every_mode() {
    let r = Root::new("filelink");
    let target = r.w("real/eicar.com", &eicar());
    r.link("real/eicar.com", "f");
    r.link("real", "d");
    for stateful in [false, true] {
        // A symlink to a file, and a file reached through a symlinked parent directory.
        for given in [s(&r.p("f")), s(&r.p("d/eicar.com"))] {
            let (code, v) = r.scan(stateful, &[&given]);
            let ctx = format!("{} {given}: {v:#}", mode(stateful));
            assert_eq!(code, 1, "{ctx}");
            assert_eq!(v["counts"]["files_scanned"], 1, "{ctx}");
            assert_eq!(v["counts"]["files_detected"], 1, "{ctx}");
            assert_eq!(paths(&v), vec![s(&target)], "{ctx}");
            assert_eq!(v["roots"], serde_json::json!([s(&target)]), "{ctx}");
            assert_eq!(v["roots_given"], serde_json::json!([given]), "{ctx}");
        }
    }
}

#[test]
fn dangling_and_looping_symlink_roots_are_errors_not_clean() {
    let r = Root::new("badlink");
    r.w("clean/a.txt", b"clean");
    r.link("missing", "dangling");
    r.link("loop-b", "loop-a");
    r.link("loop-a", "loop-b");
    r.link("self", "self");
    let clean = s(&r.p("clean"));
    for stateful in [false, true] {
        for name in ["dangling", "loop-a", "self"] {
            let plain = s(&r.p(name));
            for given in [plain.clone(), format!("{plain}/")] {
                let (code, v) = r.scan(stateful, &[&given, &clean]);
                let ctx = format!("{} {given}: {v:#}", mode(stateful));
                assert_eq!(code, 2, "an unresolvable root is incomplete, never clean: {ctx}");
                assert_eq!(v["result"], "INCOMPLETE", "{ctx}");
                assert_eq!(v["counts"]["files_error"], 1, "{ctx}");
                assert_eq!(v["counts"]["files_scanned"], 1, "the other root is still scanned: {ctx}");
                let f = file(&v, &given);
                assert_eq!(f["disposition"], "ERROR", "{ctx}");
                assert!(f["reasons"][0].get("io_error").is_some(), "{ctx}");
                assert_eq!(v["roots"][0], given.as_str(), "an unresolvable root is kept as given: {ctx}");
            }
        }
    }
}

#[test]
fn symlinks_below_a_followed_root_are_never_followed() {
    let r = Root::new("below");
    r.w("secret/eicar.com", &eicar());
    r.w("outside/ok.txt", b"ok");
    r.link("secret", "outside/to-secret");
    r.link("secret/eicar.com", "outside/to-eicar");
    r.link("outside", "x");
    let plain = s(&r.p("x"));
    for stateful in [false, true] {
        for given in [plain.clone(), format!("{plain}/")] {
            let (code, v) = r.scan(stateful, &[&given]);
            let ctx = format!("{} {given}: {v:#}", mode(stateful));
            assert_eq!(code, 0, "{ctx}");
            assert_eq!(v["counts"]["files_scanned"], 1, "{ctx}");
            assert_eq!(v["counts"]["files_detected"], 0, "{ctx}");
            for link in ["/to-secret", "/to-eicar"] {
                assert_eq!(file(&v, link)["disposition"], "SKIPPED", "{ctx}");
                assert_eq!(file(&v, link)["reasons"][0], "symlink", "{ctx}");
            }
        }
    }
}

#[test]
fn resolved_root_without_symlinks_has_no_given_paths() {
    let r = Root::new("plain");
    r.w("tree/a.txt", b"clean");
    let tree = s(&r.p("tree"));
    for stateful in [false, true] {
        let (code, v) = r.scan(stateful, &[&tree]);
        assert_eq!(code, 0, "{v:#}");
        assert_eq!(v["roots"], serde_json::json!([tree]));
        assert!(v.get("roots_given").is_none(), "absent when nothing differs (backward compatible): {v:#}");
    }
}

/// A root on a pseudo filesystem (directory or file, also reached through a symlink) is
/// refused before anything is scanned: exit 3, no report, no scan record, even next to a
/// valid root.
#[test]
fn a_root_on_a_pseudo_filesystem_is_refused_without_a_result() {
    let r = Root::new("pseudo");
    r.w("clean/a.txt", b"clean");
    symlink("/proc/sys/kernel/random", r.p("to-proc")).unwrap();
    let clean = s(&r.p("clean"));
    let rules = s(&r.p("rules"));
    for given in ["/proc/sys/kernel/random".to_string(), "/proc/version".to_string(), s(&r.p("to-proc"))] {
        for stateful in [false, true] {
            let mut a = vec!["scan", "--format", "json"];
            if !stateful {
                a.extend(["--rules", &rules]);
            }
            a.extend([clean.as_str(), given.as_str()]);
            let (code, v, e) = r.run(&a);
            let ctx = format!("{} {given}: {e} {v:#}", mode(stateful));
            assert_eq!(code, 3, "{ctx}");
            assert!(v.is_null(), "no report: {ctx}");
            assert!(e.contains("pseudo filesystem (proc)"), "{ctx}");
        }
    }
    let (_, v, _) = r.run(&["report", "list", "--format", "json"]);
    assert!(!v.to_string().contains("SCAN-"), "a refused scan leaves no record: {v:#}");
}

/// The report of a scan that crosses mounts names the pseudo filesystems it left out.
/// `/dev` holds a mounted devpts, so no privilege is needed. It also holds `/dev/shm`, where a host can have
/// any number of files of others: `/dev/pts` comes before it (names are sorted), and the time limit ends the
/// scan there.
#[test]
fn an_excluded_pseudo_filesystem_is_a_counted_scope_exclusion() {
    let r = Root::new("devpts");
    let rules = s(&r.p("rules"));
    let (_, v, e) = r.run(&["scan", "--all", "--format", "json", "--cross-mounts", "--max-duration", "20", "--rules", &rules, "/dev"]);
    let sc = &v["scope_coverage"];
    assert!(sc["policy_excluded_by_reason"]["pseudo_filesystem"].as_u64() >= Some(1), "{e} {sc:#}");
    assert_ne!(sc["coverage"], "COMPLETE", "{sc:#}");
    let f = file(&v, "/dev/pts");
    assert_eq!((&f["disposition"], &f["verdict"]), (&Value::from("SKIPPED"), &Value::from("NOT_EVALUATED")));
    assert_eq!(f["reasons"], serde_json::json!([{ "pseudo_filesystem": "devpts" }]));
}

/// A subdirectory replaced by another directory between discovery and open is reported
/// `ChangedDuringScan` and not descended into.
#[test]
fn subdir_swapped_after_discovery_is_flagged_not_walked() {
    use imvscan::filesystem::walker::{WalkEvent, WalkOptions, walk};
    use imvscan::model::Reason;
    let r = Root::new("swap");
    r.w("tree/sub/in.txt", b"in");
    r.w("tree/z.txt", b"z"); // sorts after "sub": its event fires after sub's statx, before sub is opened
    r.w("elsewhere/evil.txt", b"e");
    let tree = r.p("tree");
    let (mut files, mut errors) = (Vec::new(), Vec::new());
    walk(std::slice::from_ref(&tree), WalkOptions::default(), |ev| match ev {
        WalkEvent::File(c) => {
            if c.path.ends_with("z.txt") {
                fs::rename(tree.join("sub"), r.p("sub.orig")).unwrap();
                fs::rename(r.p("elsewhere"), tree.join("sub")).unwrap();
            }
            files.push(c.path);
        }
        WalkEvent::Error { path, reason } => errors.push((path, reason)),
        WalkEvent::Skipped { .. } | WalkEvent::Object(_) | WalkEvent::NotListed { .. } | WalkEvent::FuseEntered(_) => {}
    });
    assert_eq!(errors, vec![(tree.join("sub"), Reason::ChangedDuringScan)], "{files:?}");
    assert!(!files.iter().any(|p| p.ends_with("evil.txt")), "{files:?}");
}
