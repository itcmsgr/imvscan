// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Self-test command: every step, no change of the application state, damaged and missing rules, no temporary directory, interruption, clean-up
// Implements: ADR-011, ADR-014, ADR-044
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — self-test tests
// =============================================================================
//! `imvscan selftest`: what it proves, that it changes nothing, and that it fails when it must.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::{PrivateDir, TMPDIR};

struct Root(PrivateDir);

impl Root {
    fn new(tag: &str) -> Self {
        let r = Root(PrivateDir::new(tag));
        fs::create_dir_all(r.p("usr/share/imvscan/feeds")).unwrap();
        fs::create_dir_all(r.p("tmp")).unwrap();
        r.w("etc/imvscan/rules.d/local.ndb", b"Test.Local:0:*:494d565343414e2d4f574e\n");
        r
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, data: &[u8]) {
        fs::create_dir_all(self.p(rel).parent().unwrap()).unwrap();
        fs::write(self.p(rel), data).unwrap();
    }
    /// The temporary directory of the program is `tmp` below the root, so that its content can be seen.
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.arg("--root").arg(self.0.as_os_str()).args(args).env_remove("IMVSCAN_ROOT").env(TMPDIR, self.p("tmp"));
        c
    }
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let o = self.cmd(args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn selftest(&self) -> (i32, Value) {
        let (c, o, e) = self.run(&["selftest", "--json"]);
        (c, serde_json::from_str(&o).unwrap_or_else(|x| panic!("{x}: {o} {e}")))
    }
    fn compile(&self) {
        let (c, _, e) = self.run(&["signatures", "compile"]);
        assert_eq!(c, 0, "{e}");
    }
    fn left(&self) -> usize {
        fs::read_dir(self.p("tmp")).unwrap().count()
    }
}

/// Mode, size, times, inode and content of a file.
type Seen = (u32, u64, i64, i64, u64, Vec<u8>);

/// Path -> (mode, size, modification time, inode, content) of everything below the directory.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Seen> {
    let mut m = BTreeMap::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let s = fs::symlink_metadata(&p).unwrap();
            let data = if s.is_file() { fs::read(&p).unwrap() } else { Vec::new() };
            if s.is_dir() {
                dirs.push(p.clone());
            }
            m.insert(p, (s.mode(), s.size(), s.mtime(), s.mtime_nsec(), s.ino(), data));
        }
    }
    m
}

#[test]
fn every_step_passes_and_nothing_of_the_installation_changes() {
    let r = Root::new("st-pass");
    r.compile();
    r.w("tree/a.txt", b"plain");
    assert_eq!(r.run(&["scan", r.p("tree").to_str().unwrap()]).0, 0);
    let before = snapshot(&r.p("var"));
    assert!(before.keys().any(|p| p.ends_with("state.sqlite")) && before.keys().any(|p| p.ends_with("snapshot.json")), "test premise");
    let (c, v) = r.selftest();
    assert_eq!(
        (c, v["result"].as_str(), v["engine"].as_str(), v["exit_code"].as_i64()),
        (0, Some("PASSED"), Some("PASSED"), Some(0)),
        "{v:#}"
    );
    let steps: Vec<_> =
        v["steps"].as_array().unwrap().iter().map(|s| (s["step"].as_str().unwrap(), s["status"].as_str().unwrap())).collect();
    let want = [
        "private_directory",
        "engine_start",
        "rule_loading",
        "hash_match",
        "literal_match",
        "yara_match",
        "test_file",
        "negative_control",
        "report",
        "exit_codes",
    ];
    assert_eq!(steps, want.map(|s| (s, "PASSED")));
    let i = &v["installed_rules"];
    assert_eq!((i["status"].as_str(), i["rules_active"].as_u64()), (Some("ACTIVE"), Some(1)), "{i}");
    let (c, text, _) = r.run(&["selftest"]);
    assert!(c == 0 && text.contains("Selftest   : PASSED") && text.contains("It says nothing about malware on this server."), "{text}");
    // Scan history, cache, reports, metrics, database, generations: the same files with the same bytes and times.
    assert!(snapshot(&r.p("var")) == before, "the self-test changed the state of the application");
    assert_eq!(r.left(), 0, "temporary files left");
}

#[test]
fn it_creates_no_state_and_tells_missing_rules_from_damaged_ones() {
    let r = Root::new("st-rules");
    // No provider and no active generation: a scan is refused, although the engine works.
    let (c, v) = r.selftest();
    assert_eq!((c, v["engine"].as_str(), v["installed_rules"]["status"].as_str()), (3, Some("PASSED"), Some("FAILED")), "{v:#}");
    assert_eq!(v["result"], "FAILED");
    assert!(!r.p("var").exists(), "state created");
    // One changed byte in the active generation.
    r.compile();
    assert_eq!(r.selftest().0, 0);
    let file = snapshot(&r.p("var")).into_keys().find(|p| p.ends_with("local.ndb")).expect("compiled source");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let mut b = fs::read(&file).unwrap();
    b[0] ^= 1;
    fs::write(&file, b).unwrap();
    let (c, v) = r.selftest();
    assert_eq!((c, v["engine"].as_str(), v["installed_rules"]["status"].as_str()), (3, Some("PASSED"), Some("FAILED")), "{v:#}");
}

#[test]
fn no_temporary_directory_is_a_failed_prerequisite() {
    let r = Root::new("st-notmp");
    r.compile();
    let o = r.cmd(&["selftest", "--json"]).env(TMPDIR, r.p("missing")).output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        (o.status.code(), v["result"].as_str(), v["steps"][0]["status"].as_str()),
        (Some(3), Some("FAILED"), Some("FAILED")),
        "{v:#}"
    );
    assert!(v["steps"].as_array().unwrap()[1..].iter().all(|s| s["status"] == "NOT_RUN"), "{v:#}");
}

/// Whenever the signal arrives: the program ends by itself, and its directory is gone.
#[test]
fn a_signal_leaves_nothing_behind() {
    let r = Root::new("st-signal");
    r.compile();
    let mut interrupted = 0;
    for (i, sig) in ["INT", "TERM", "HUP"].iter().cycle().take(9).enumerate() {
        let mut child = r.cmd(&["selftest", "--json"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        // Handlers are installed before the directory is created.
        while r.left() == 0 {
            assert!(child.try_wait().unwrap().is_none(), "ended before its directory was seen");
            std::thread::yield_now();
        }
        std::thread::sleep(std::time::Duration::from_millis(i as u64 * 4));
        assert!(Command::new("kill").args([&format!("-{sig}"), &child.id().to_string()]).status().is_ok());
        let o = child.wait_with_output().unwrap();
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        match o.status.code() {
            Some(2) => {
                assert!(v["interrupted"] == true && v["result"] != "PASSED", "{v:#}");
                interrupted += 1;
            }
            // The signal came after the last step.
            c => assert_eq!((c, v["result"].as_str()), (Some(0), Some("PASSED")), "{v:#}"),
        }
        assert_eq!(r.left(), 0, "SIG{sig} left temporary files");
    }
    assert!(interrupted > 0, "no run was interrupted");
}
