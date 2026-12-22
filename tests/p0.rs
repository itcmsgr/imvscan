// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: P0 acceptance tests: detection, skips, accounting, read-only determinism, atomic output
// Implements: SEC-001, SEC-005, SEC-006, ADR-036, ADR-039, D-01
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — acceptance test implementation with synthetic fixtures
// =============================================================================
//! P0 acceptance tests. All fixtures are synthetic, generated at test time.
//! No live malware, no network.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

const MARKER: &[u8] = b"IMVSCAN-SYNTHETIC-PATTERN-0001";
const YARA_MARKER: &str = "IMVSCAN_SYNTHETIC_YARA_7f3a";

static N: AtomicU32 = AtomicU32::new(0);

struct Fx {
    root: PathBuf,
}
impl Fx {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("imvscan-p0-{}-{}-{}", std::process::id(), tag, N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("rules")).unwrap();
        fs::create_dir_all(root.join("tree")).unwrap();
        Fx { root }
    }
    fn rules(&self) -> PathBuf {
        self.root.join("rules")
    }
    fn tree(&self) -> PathBuf {
        self.root.join("tree")
    }
    fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        p
    }
}
impl Drop for Fx {
    fn drop(&mut self) {
        // restore permissions so cleanup works
        let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&self.root).status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn md5(b: &[u8]) -> String {
    use md5::Digest;
    hex(&md5::Md5::digest(b))
}
fn sha256(b: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(b))
}

fn run(args: &[&str], extra: &[&Path]) -> (i32, Value) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
    c.args(args);
    for p in extra {
        c.arg(p);
    }
    let o = c.output().unwrap();
    let code = o.status.code().unwrap_or(-1);
    let v = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
    (code, v)
}

fn scan(fx: &Fx, extra_args: &[&str]) -> (i32, Value) {
    let rules = fx.rules();
    let tree = fx.tree();
    let mut args = vec!["scan", "--all", "--rules", rules.to_str().unwrap()];
    args.extend_from_slice(extra_args);
    run(&args, &[&tree])
}

fn file<'a>(v: &'a Value, suffix: &str) -> &'a Value {
    v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"].as_str().unwrap().ends_with(suffix))
        .unwrap_or_else(|| panic!("no file {suffix}"))
}

fn base_rules(fx: &Fx) {
    fx.write("rules/p0.ndb", format!("Synthetic.Pattern.1:0:*:{}\n", hex(MARKER)).as_bytes());
}

#[test]
fn clean_tree_is_complete_no_match_exit_0() {
    let fx = Fx::new("clean");
    base_rules(&fx);
    fx.write("tree/a.txt", b"hello");
    fx.write("tree/sub/b.txt", b"world");
    let (code, v) = scan(&fx, &[]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["result"], "COMPLETE_NO_MATCH");
    assert_eq!(v["counts"]["files_scanned"], 2);
    assert_eq!(file(&v, "a.txt")["verdict"], "NO_MATCH");
    assert_eq!(file(&v, "a.txt")["coverage"], "COMPLETE");
}

#[test]
fn literal_pattern_detected_exit_1() {
    let fx = Fx::new("pattern");
    base_rules(&fx);
    let mut data = b"prefix-".to_vec();
    data.extend_from_slice(MARKER);
    data.extend_from_slice(b"-suffix");
    fx.write("tree/x/evil.bin", &data);
    fx.write("tree/ok.txt", b"ok");
    let (code, v) = scan(&fx, &[]);
    assert_eq!(code, 1);
    let f = file(&v, "evil.bin");
    assert_eq!(f["verdict"], "DETECTED");
    assert_eq!(f["coverage"], "COMPLETE");
    assert_eq!(f["findings"][0]["engine"], "pattern");
    assert_eq!(f["findings"][0]["rule_id"], "p0.ndb:1:Synthetic.Pattern.1");
}

#[test]
fn hash_requires_exact_size_md5_and_sha256() {
    let fx = Fx::new("hash");
    let a = b"synthetic hash target A";
    let b = b"synthetic hash target B (sha256)";
    fx.write(
        "rules/p0.hdb",
        format!("{}:{}:Synthetic.Hash.A\n{}:{}:Synthetic.Hash.WrongSize\n", md5(a), a.len(), md5(a), a.len() + 1).as_bytes(),
    );
    fx.write("rules/p0.hsb", format!("{}:{}:Synthetic.Hash.B:51\n", sha256(b), b.len()).as_bytes());
    fx.write("tree/a", a);
    fx.write("tree/b", b);
    fx.write("tree/c", b"other");
    let (code, v) = scan(&fx, &[]);
    assert_eq!(code, 1);
    let fa = file(&v, "/a");
    assert_eq!(fa["findings"].as_array().unwrap().len(), 1, "wrong-size signature must not match");
    assert_eq!(fa["findings"][0]["rule_name"], "Synthetic.Hash.A");
    assert_eq!(file(&v, "/b")["findings"][0]["rule_name"], "Synthetic.Hash.B");
    assert_eq!(file(&v, "/c")["verdict"], "NO_MATCH");
}

#[cfg(feature = "yara-engine")]
#[test]
fn yara_rule_detected() {
    let fx = Fx::new("yara");
    fx.write("rules/p0.yar", format!("rule Synthetic_Yara {{ strings: $a = \"{YARA_MARKER}\" condition: $a }}\n").as_bytes());
    fx.write("tree/y.txt", format!("xx {YARA_MARKER} yy").as_bytes());
    fx.write("tree/n.txt", b"nothing");
    let (code, v) = scan(&fx, &[]);
    assert_eq!(code, 1, "{v:#}");
    let f = file(&v, "y.txt");
    assert_eq!(f["findings"][0]["engine"], "yara");
    assert_eq!(f["findings"][0]["rule_id"], "p0.yar:Synthetic_Yara");
    assert_eq!(v["rules"]["yara_rules"], 1);
}

#[cfg(feature = "yara-engine")]
#[test]
fn yara_compile_error_is_counted_not_dropped() {
    let fx = Fx::new("yarabad");
    base_rules(&fx);
    fx.write("rules/bad.yar", b"rule Broken { condition: undefined_identifier }\n");
    let (code, v) = run(&["rules", "coverage", fx.rules().to_str().unwrap()], &[]);
    assert_eq!(code, 0);
    let bad = v["coverage"]["sources"].as_array().unwrap().iter().find(|s| s["source"] == "bad.yar").unwrap();
    assert_eq!(bad["invalid"]["yara_compile_error"], 1);
    assert!(bad["error"].as_str().unwrap().len() > 3);
}

#[test]
fn oversized_file_is_partial_exit_2() {
    let fx = Fx::new("big");
    base_rules(&fx);
    let mut big = vec![b'z'; 4096];
    big[100..100 + MARKER.len()].copy_from_slice(MARKER);
    fx.write("tree/big.bin", &big);
    let (code, v) = scan(&fx, &["--max-body-size", "1024"]);
    assert_eq!(code, 2, "oversized body must not be NO_MATCH: {v:#}");
    let f = file(&v, "big.bin");
    assert_eq!(f["verdict"], "NOT_EVALUATED");
    assert_eq!(f["coverage"], "PARTIAL");
    assert!(f["reasons"].as_array().unwrap().contains(&Value::from("size_limit")));
    assert_eq!(v["result"], "INCOMPLETE");
}

#[test]
fn oversized_hash_match_still_detected_exit_1_precedence() {
    let fx = Fx::new("bighash");
    let big = vec![b'q'; 5000];
    fx.write("rules/p0.hdb", format!("{}:{}:Synthetic.Big\n", md5(&big), big.len()).as_bytes());
    fx.write("tree/big.bin", &big);
    fx.write("tree/big2.bin", &vec![b'r'; 6000]);
    let (code, v) = scan(&fx, &["--max-body-size", "1024"]);
    assert_eq!(code, 1, "detection takes precedence over incompleteness (D-01)");
    let f = file(&v, "big.bin");
    assert_eq!(f["verdict"], "DETECTED");
    assert_eq!(f["coverage"], "PARTIAL");
    assert_eq!(file(&v, "big2.bin")["coverage"], "PARTIAL");
}

#[test]
fn symlinks_are_skipped_never_followed() {
    let fx = Fx::new("symlink");
    base_rules(&fx);
    let outside = fx.write("outside/evil.bin", MARKER);
    symlink(&outside, fx.tree().join("link-to-evil")).unwrap();
    symlink(fx.root.join("outside"), fx.tree().join("link-to-dir")).unwrap();
    fx.write("tree/ok.txt", b"ok");
    let (code, v) = scan(&fx, &[]);
    assert_eq!(code, 0, "symlink targets outside the root must not be scanned: {v:#}");
    let l = file(&v, "link-to-evil");
    assert_eq!(l["disposition"], "SKIPPED");
    assert_eq!(l["reasons"][0], "symlink");
    assert_eq!(file(&v, "link-to-dir")["disposition"], "SKIPPED");
    assert_eq!(v["counts"]["files_detected"], 0);
}

#[test]
fn fifo_is_skipped_without_blocking() {
    let fx = Fx::new("fifo");
    base_rules(&fx);
    let st = Command::new("mkfifo").arg(fx.tree().join("pipe")).status().unwrap();
    assert!(st.success());
    let (code, v) = scan(&fx, &[]);
    assert_eq!(code, 0);
    let f = file(&v, "pipe");
    assert_eq!(f["disposition"], "SKIPPED");
    assert_eq!(f["reasons"][0]["not_regular_file"], "fifo");
}

#[test]
fn unreadable_file_is_error_exit_2() {
    if std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("0"))
    {
        eprintln!("skipped: running as root");
        return;
    }
    let fx = Fx::new("perm");
    base_rules(&fx);
    let p = fx.write("tree/secret", b"data");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    let d = fx.tree().join("lockeddir");
    fs::create_dir(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
    let (code, v) = scan(&fx, &[]);
    assert_eq!(code, 2, "{v:#}");
    let f = file(&v, "secret");
    assert_eq!(f["disposition"], "ERROR");
    assert_eq!(f["coverage"], "NOT_SCANNED");
    assert_eq!(f["reasons"][0], "permission_denied");
    assert_eq!(file(&v, "lockeddir")["disposition"], "ERROR");
}

#[test]
fn coverage_accounting_reconciles() {
    let fx = Fx::new("cov");
    let lines = [
        format!("Good.1:0:*:{}", hex(MARKER)),
        format!("Dup.1:0:*:{}", hex(MARKER)),
        "Wild.1:0:*:414243??4445".to_string(),
        "Target.1:1:*:41424344".to_string(),
        "Off.1:0:EP+10:41424344".to_string(),
        "Short.1:0:*:4142".to_string(),
        "BadHex.1:0:*:41ZZ4344".to_string(),
        "missing:fields".to_string(),
        String::new(),
    ];
    fx.write("rules/a.ndb", (lines.join("\r\n") + "\n").as_bytes());
    fx.write("rules/b.hdb", b"00112233445566778899aabbccddeeff:*:Wildcard.Size\nnothex:10:Bad\n");
    fx.write("rules/notes.txt", b"ignored");
    let (code, v) = run(&["rules", "coverage", fx.rules().to_str().unwrap()], &[]);
    assert_eq!(code, 0, "{v:#}");
    let s = &v["coverage"]["sources"];
    let a = s.as_array().unwrap().iter().find(|x| x["source"] == "a.ndb").unwrap();
    // P1 semantics (ADR-038): `??` wildcards and 2-byte static literals are supported.
    assert_eq!(a["physical_lines"], 9);
    assert_eq!(a["native_supported"], 4, "Good, Dup, Wild (??), Short (2 static bytes)");
    assert_eq!(a["duplicate_aliases"], 1);
    assert_eq!(a["non_rule_lines"], 1);
    assert_eq!(a["unsupported"]["target_type_1_pe"], 1);
    assert_eq!(a["unsupported"]["offset_executable"], 1);
    assert_eq!(a["invalid"]["hex"], 1);
    assert_eq!(a["invalid"]["field_count"], 1);
    let b = s.as_array().unwrap().iter().find(|x| x["source"] == "b.hdb").unwrap();
    assert_eq!(b["invalid"]["wildcard_size_without_flevel_73"], 1, "`*` size needs MinFL >= 73");
    assert_eq!(b["invalid"]["hash_hex"], 1);
    assert_eq!(v["coverage"]["ignored_files"][0], "notes.txt");
    assert_eq!(v["summary"]["reconciled"], true);
    assert_eq!(v["summary"]["unique_body_signatures"], 3, "Good=Dup (shared), Wild, Short");
}

#[test]
fn missing_rules_dir_is_config_error_exit_3() {
    let fx = Fx::new("cfg");
    let missing = fx.root.join("nope");
    let (code, _) = run(&["scan", "--rules", missing.to_str().unwrap()], &[&fx.tree()]);
    assert_eq!(code, 3);
    let (code, _) = run(&["scan", "--workers", "0", "--rules", fx.rules().to_str().unwrap()], &[&fx.tree()]);
    assert_eq!(code, 3);
}

/// Snapshot (path, size, mtime, mode, content hash) of every entry under `root`.
fn snapshot(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            let h = if m.is_file() { sha256(&fs::read(&p).unwrap()) } else { String::new() };
            use std::os::unix::fs::MetadataExt;
            out.push(format!("{} {} {} {} {} {}", p.display(), m.len(), m.mtime(), m.mtime_nsec(), m.mode(), h));
            if m.is_dir() {
                stack.push(p);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn scan_is_read_only_and_deterministic() {
    let fx = Fx::new("ro");
    base_rules(&fx);
    for i in 0..50 {
        let mut d = format!("file {i}").into_bytes();
        if i % 7 == 0 {
            d.extend_from_slice(MARKER);
        }
        fx.write(&format!("tree/d{}/f{i}.bin", i % 5), &d);
    }
    let before = snapshot(&fx.tree());
    let (c1, v1) = scan(&fx, &["--workers", "4"]);
    let (c2, v2) = scan(&fx, &["--workers", "1"]);
    let after = snapshot(&fx.tree());
    assert_eq!(before, after, "scan modified the tree");
    assert_eq!(c1, 1);
    assert_eq!(c1, c2);
    assert_eq!(v1["files"], v2["files"], "results must not depend on worker count");
    assert_eq!(v1["counts"]["files_detected"], 8);
}

#[test]
fn file_root_and_non_utf8_names() {
    let fx = Fx::new("names");
    base_rules(&fx);
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::OsStr::from_bytes(b"bad-\xff-name");
    fs::write(fx.tree().join(name), MARKER).unwrap();
    let (code, v) = scan(&fx, &[]);
    assert_eq!(code, 1);
    let f = &v["files"][0];
    assert_eq!(f["path_lossy"], true);
    assert_eq!(f["verdict"], "DETECTED");
    // A single file given as the root.
    let single = fx.write("tree/single.txt", MARKER);
    let (code, v) = run(&["scan", "--rules", fx.rules().to_str().unwrap()], &[&single]);
    assert_eq!(code, 1);
    assert_eq!(v["counts"]["files_scanned"], 1);
}

/// SEC-006: a file modified between discovery and read is flagged, never a clean COMPLETE result.
#[test]
fn file_changed_after_discovery_is_flagged() {
    use imvscan::filesystem::reader::{HashWant, read_candidate};
    use imvscan::filesystem::walker::{WalkEvent, WalkOptions, walk};
    use imvscan::model::Reason;
    let fx = Fx::new("toctou");
    let p = fx.write("tree/victim.txt", b"original content");
    let mut cands = Vec::new();
    walk(&[fx.tree()], WalkOptions::default(), |ev| {
        if let WalkEvent::File(c) = ev {
            cands.push(c)
        }
    });
    assert_eq!(cands.len(), 1);
    fs::write(&p, b"replaced with different, longer content").unwrap();
    let mut body = Vec::new();
    let out = read_candidate(&cands[0], 1 << 20, |_| HashWant::default(), &mut body).unwrap();
    assert!(out.reasons.contains(&Reason::ChangedDuringScan), "{:?}", out.reasons);
    // Replacement by rename (new inode) is also detected.
    let (c2, tmp) = (cands.pop().unwrap(), fx.write("tree/new.tmp", b"swapped"));
    fs::rename(&tmp, &p).unwrap();
    let out = read_candidate(&c2, 1 << 20, |_| HashWant::default(), &mut body).unwrap();
    assert!(out.reasons.contains(&Reason::ChangedDuringScan));
}

fn run_env(env: (&str, &str), args: &[&str], extra: &[&Path]) -> (i32, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
    c.env(env.0, env.1).args(args);
    for p in extra {
        c.arg(p);
    }
    let o = c.output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// ADR-036: a defect (panic) in a worker or in the main thread is an internal failure:
/// exit 4, no report on stdout, never a configuration error and never a result.
#[cfg(debug_assertions)]
#[test]
fn internal_failure_is_exit_4_without_report() {
    let fx = Fx::new("fault");
    base_rules(&fx);
    fx.write("tree/a.txt", MARKER); // a detection must NOT win over an internal failure
    let rules = fx.rules();
    for point in ["worker", "after_scan", "before_output"] {
        let (code, out, err) = run_env(("IMVSCAN_FAULT", point), &["scan", "--rules", rules.to_str().unwrap()], &[&fx.tree()]);
        assert_eq!(code, 4, "{point}: {err}");
        assert!(out.is_empty(), "{point}: no report may be emitted, got {out}");
        assert!(err.contains("INTERNAL FAILURE") && err.contains("injected fault"), "{point}: {err}");
    }
}

/// --output is atomic: on success the file holds a complete report; on an internal
/// failure the target is not created and no temp file is left behind.
#[test]
fn output_file_is_atomic() {
    let fx = Fx::new("output");
    base_rules(&fx);
    fx.write("tree/a.txt", b"clean");
    let out = fx.root.join("report.json");
    let (code, _, _) =
        run_env(("X", "1"), &["scan", "--rules", fx.rules().to_str().unwrap(), "--output", out.to_str().unwrap()], &[&fx.tree()]);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(v["complete"], true);
    assert_eq!(v["metrics"]["corpus_bytes"], 5);
    if cfg!(debug_assertions) {
        let out2 = fx.root.join("report2.json");
        let (code, _, _) = run_env(
            ("IMVSCAN_FAULT", "before_output"),
            &["scan", "--rules", fx.rules().to_str().unwrap(), "--output", out2.to_str().unwrap()],
            &[&fx.tree()],
        );
        assert_eq!(code, 4);
        assert!(!out2.exists());
        assert!(!fs::read_dir(&fx.root).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains(".tmp-")));
    }
}

/// ADR-039: byte accounting reconciles — corpus = read + not read; engines see only what was read.
#[test]
fn byte_metrics_reconcile() {
    let fx = Fx::new("bytes");
    base_rules(&fx);
    fx.write("tree/small.txt", &[b'a'; 1000]);
    fx.write("tree/big.bin", &vec![b'b'; 5000]); // oversized with --max-body-size 2048, no hash rule → not read
    let (code, v) = scan(&fx, &["--max-body-size", "2048"]);
    assert_eq!(code, 2);
    let m = &v["metrics"];
    assert_eq!(m["corpus_bytes"], 6000);
    assert_eq!(m["bytes_read"], 1000);
    assert_eq!(m["bytes_not_read"], 5000);
    assert_eq!(m["bytes_inspected_pattern"], 1000);
    assert_eq!(m["bytes_inspected_hash"], 0);
}
