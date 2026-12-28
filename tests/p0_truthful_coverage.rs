// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Truthful coverage tests: policy exclusions, rule coverage, zero-rule refusal, unpacked containers, DETECTED with PARTIAL in health
// Implements: ADR-011, ADR-014
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — coverage-truthfulness test implementation with synthetic fixtures
// Assisted-by: Claude Code (Anthropic) — incomplete-reason count and health warning tests
// Assisted-by: Claude Code (Anthropic) — coverage-versus-verdict, exit-code and operator report tests
// Assisted-by: Claude Code (Anthropic) — report and process exit-code equality tests
// =============================================================================
//! A scan never claims more coverage than it achieved. Scope coverage, detection coverage,
//! rule coverage and the verdict are separate dimensions of the report:
//!
//! * policy exclusions (symlinks below a root, non-regular files, other mounts) are counted
//!   per reason and listed, and qualify "complete" without making the result INCOMPLETE;
//!   failures inside the scope make it INCOMPLETE;
//! * the share of the rule set that is not executed is reported next to the verdict
//!   without changing the exit code;
//! * `report health` shows DETECTED and PARTIAL coverage together;
//! * a rule set with no executable rule is refused (exit 3) instead of reporting clean;
//! * containers whose members are not unpacked are a separate category, NOT_UNPACKED
//!   (`container_not_unpacked`), counted and cached, without changing the exit code; so are
//!   packages (deb, rpm), ar and cpio archives and ELF files with compressed sections, and a
//!   COMPLETE result cached for them by an older binary is not reused. The same holds for PDF, OLE2,
//!   woff and woff2 files.
//!
//! Portable mode, synthetic data; the EICAR test string is assembled at run time.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};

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

fn eicar_rule() -> String {
    format!("Test.EICAR:0:*:{}\n", hex(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"))
}

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn s(&self, rel: &str) -> String {
        self.p(rel).to_str().unwrap().to_string()
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn raw(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
            .env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        let (c, o, e) = self.raw(args);
        (c, serde_json::from_str(&o).unwrap_or(Value::Null), e)
    }
    /// Development-mode scan (`--rules <root>/rules`) of `tree`, JSON report.
    fn scan_dev(&self, extra: &[&str], tree: &str) -> (i32, Value, String) {
        let rules = self.s("rules");
        let mut a = vec!["scan", "--format", "json", "--rules", &rules];
        a.extend_from_slice(extra);
        let t = self.s(tree);
        a.push(&t);
        self.run(&a)
    }
}

fn not_root(r: &Root) -> bool {
    let probe = r.w("probe", b"x");
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read(&probe).is_ok();
    fs::remove_file(&probe).unwrap();
    !readable
}

fn file<'a>(v: &'a Value, suffix: &str) -> &'a Value {
    v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"].as_str().unwrap().ends_with(suffix))
        .unwrap_or_else(|| panic!("no file {suffix}: {v:#}"))
}

// ---------------------------------------------------------------------------------------------
// Scope coverage: policy exclusions are visible; failures are not complete
// ---------------------------------------------------------------------------------------------

#[test]
fn policy_exclusions_are_counted_listed_and_qualify_complete() {
    let r = Root::new("policy");
    r.w("rules/local.ndb", eicar_rule().as_bytes());
    r.w("tree/clean.txt", b"clean");
    symlink(r.p("tree/clean.txt"), r.p("tree/link")).unwrap();
    let fifo = Command::new("mkfifo").arg(r.p("tree/pipe")).status().unwrap();
    assert!(fifo.success());

    let (c, v, e) = r.scan_dev(&[], "tree");
    assert_eq!(c, 0, "a requested or default policy exclusion is not a failure: {e} {v:#}");
    assert_eq!(v["result"], "COMPLETE_NO_MATCH");
    let sc = &v["scope_coverage"];
    assert_eq!(sc["coverage"], "COMPLETE_WITHIN_POLICY", "{v:#}");
    assert_eq!(sc["policy_excluded"], 2, "{sc:#}");
    assert_eq!(sc["policy_excluded_by_reason"], json!({ "symlink": 1, "not_regular_file": 1 }), "{sc:#}");
    assert_eq!(
        sc["policy_excluded_paths"],
        json!([{ "path": r.s("tree/link"), "reason": "symlink" }, { "path": r.s("tree/pipe"), "reason": "not_regular_file" }]),
        "listed in path order: {sc:#}"
    );
    assert_eq!(sc["policy_excluded_paths_truncated"], false);
    assert_eq!(sc["failed"], 0);
    assert_eq!(v["counts"]["files_incomplete"], 0);

    // The human report qualifies "complete" and names the exclusions.
    let rules = r.s("rules");
    let tree = r.s("tree");
    let (c, out, _) = r.raw(&["scan", "--format", "human", "--rules", &rules, &tree]);
    assert_eq!(c, 0);
    assert!(out.contains("complete within policy: 2 excluded"), "{out}");
    assert!(!out.contains("complete coverage"), "{out}");
    assert!(out.contains("Scope      : COMPLETE_WITHIN_POLICY  2 policy-excluded (not_regular_file 1, symlink 1)  failed 0"), "{out}");

    // Nothing excluded: plain complete coverage.
    fs::remove_file(r.p("tree/link")).unwrap();
    fs::remove_file(r.p("tree/pipe")).unwrap();
    let (c, v, _) = r.scan_dev(&[], "tree");
    assert_eq!(c, 0);
    assert_eq!(v["scope_coverage"]["coverage"], "COMPLETE", "{v:#}");
    assert_eq!(v["scope_coverage"]["policy_excluded"], 0);
    let (_, out, _) = r.raw(&["scan", "--format", "human", "--rules", &rules, &tree]);
    assert!(out.contains("complete coverage of the stored bytes, no rule matched"), "{out}");
}

#[test]
fn excluded_path_list_is_bounded_but_the_count_is_not() {
    let r = Root::new("bounded");
    r.w("rules/local.ndb", eicar_rule().as_bytes());
    r.w("tree/clean.txt", b"clean");
    for i in 0..130 {
        symlink("clean.txt", r.p(&format!("tree/l{i:03}"))).unwrap();
    }
    let (c, v, _) = r.scan_dev(&[], "tree");
    assert_eq!(c, 0);
    let sc = &v["scope_coverage"];
    assert_eq!(sc["policy_excluded"], 130);
    assert_eq!(sc["policy_excluded_paths"].as_array().unwrap().len(), 100);
    assert_eq!(sc["policy_excluded_paths_truncated"], true);
}

#[test]
fn failures_inside_the_scope_are_incomplete_and_symlink_roots_are_reported_truthfully() {
    let r = Root::new("failures");
    r.w("rules/local.ndb", eicar_rule().as_bytes());
    r.w("real/clean.txt", b"clean");
    // A dangling root: an error for that root, never a clean result.
    symlink(r.p("missing"), r.p("dangling")).unwrap();
    let (rules, dangling, real) = (r.s("rules"), r.s("dangling"), r.s("real"));
    let (c, v, _) = r.run(&["scan", "--format", "json", "--rules", &rules, &dangling, &real]);
    assert_eq!(c, 2, "{v:#}");
    assert_eq!(v["result"], "INCOMPLETE");
    assert_eq!(v["scope_coverage"]["coverage"], "INCOMPLETE", "{v:#}");
    assert_eq!(v["scope_coverage"]["failed"], 1);

    // A symlink root is resolved once; the report says what was scanned and what was given.
    symlink(r.p("real"), r.p("link")).unwrap();
    let (c, v, _) = r.scan_dev(&[], "link");
    assert_eq!(c, 0, "{v:#}");
    assert_eq!(v["roots"], json!([r.s("real")]));
    assert_eq!(v["roots_given"], json!([r.s("link")]));
    assert_eq!(v["scope_coverage"]["coverage"], "COMPLETE", "{v:#}");
    let rules = r.s("rules");
    let link = r.s("link");
    let (_, out, _) = r.raw(&["scan", "--format", "human", "--rules", &rules, &link]);
    assert!(out.contains(&format!("Root       : {} (given as {link};", r.s("real"))), "{out}");

    // An unreadable directory inside the scope: a failure, INCOMPLETE (exit 2).
    if not_root(&r) {
        r.w("tree/ok.txt", b"clean");
        r.w("tree/locked/secret.txt", b"clean");
        fs::set_permissions(r.p("tree/locked"), fs::Permissions::from_mode(0o000)).unwrap();
        let (c, v, _) = r.scan_dev(&[], "tree");
        fs::set_permissions(r.p("tree/locked"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(c, 2, "{v:#}");
        assert_eq!(v["scope_coverage"]["coverage"], "INCOMPLETE", "{v:#}");
        assert_eq!(v["scope_coverage"]["failed"], 1);
    }
}

// ---------------------------------------------------------------------------------------------
// Rule coverage next to the verdict
// ---------------------------------------------------------------------------------------------

#[test]
fn rule_coverage_is_reported_next_to_the_verdict_without_changing_the_exit_code() {
    let r = Root::new("rulecov");
    // One active rule, one invalid rule (ndb partially executed), a deferred format (not executed).
    r.w("rules/local.ndb", format!("{}garbage-without-fields\n", eicar_rule()).as_bytes());
    r.w("rules/extra.cdb", b"Deferred.One;Engine:51-255,Target:0;0;41414141\nDeferred.Two;Engine:51-255,Target:0;0;42424242\n");
    r.w("tree/clean.txt", b"clean");
    let (c, v, e) = r.scan_dev(&[], "tree");
    assert_eq!(c, 0, "rule coverage never changes the exit code: {e}");
    assert_eq!(v["result"], "COMPLETE_NO_MATCH");
    let rc = &v["rule_coverage"];
    assert_eq!(rc["rules_received"], 4, "{rc:#}");
    assert_eq!(rc["rules_active"], 1, "{rc:#}");
    assert_eq!(rc["rules_invalid"], 1, "{rc:#}");
    assert_eq!(rc["rules_unsupported"], 2, "{rc:#}");
    assert_eq!(rc["active_pct"], 25.0, "{rc:#}");
    assert_eq!(rc["complete"], false);
    assert_eq!(rc["formats_not_executed"], json!(["cdb"]), "{rc:#}");
    assert_eq!(rc["formats_partially_executed"], json!(["ndb"]), "{rc:#}");

    let rules = r.s("rules");
    let tree = r.s("tree");
    let (_, out, _) = r.raw(&["scan", "--format", "human", "--rules", &rules, &tree]);
    assert!(out.contains("Rule cov.  : active 1 of 4 received (25.0%); formats not executed: cdb; partially executed: ndb"), "{out}");

    // A fully executed rule set is complete.
    fs::remove_file(r.p("rules/extra.cdb")).unwrap();
    r.w("rules/local.ndb", eicar_rule().as_bytes());
    let (_, v, _) = r.scan_dev(&[], "tree");
    assert_eq!(v["rule_coverage"]["complete"], true, "{v:#}");
    assert_eq!(v["rule_coverage"]["formats_not_executed"], json!([]));
}

// ---------------------------------------------------------------------------------------------
// Zero executable rules: refused
// ---------------------------------------------------------------------------------------------

/// Rule files of a development rules directory: (file name, content).
type RuleFiles<'a> = &'a [(&'a str, &'a [u8])];

#[test]
fn a_rule_set_without_executable_rules_is_refused() {
    let r = Root::new("zero");
    r.w("tree/clean.txt", b"clean");
    let cases: &[(&str, RuleFiles)] = &[
        ("empty", &[]),
        ("all invalid", &[("local.ndb", &b"garbage\nmore garbage\n"[..])]),
        ("deferred only", &[("extra.cdb", &b"Deferred.One;Engine:51-255,Target:0;0;41414141\n"[..])]),
    ];
    for (what, files) in cases {
        let _ = fs::remove_dir_all(r.p("rules"));
        fs::create_dir_all(r.p("rules")).unwrap();
        for (name, data) in *files {
            r.w(&format!("rules/{name}"), data);
        }
        let (c, out, e) = r.raw(&["scan", "--rules", &r.s("rules"), &r.s("tree")]);
        assert_eq!(c, 3, "{what}: a scan with no detection logic is a usage/prerequisite error: {out} {e}");
        assert!(out.is_empty(), "{what}: no scan result: {out}");
        assert!(e.contains("refusing to scan: the rule set has no executable rule"), "{what}: {e}");
    }
    // A generation with no executable rule is never published, so it cannot be activated.
    r.w("etc/imvscan/rules.d/local.ndb", b"garbage\n");
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_ne!(c, 0, "{e}");
    assert!(e.contains("no executable rule"), "{e}");
    let (c, _, _) = r.run(&["scan", &r.s("tree")]);
    assert_eq!(c, 3, "no generation: no scan");
    assert!(!r.p("var/lib/imvscan/reports").exists() || fs::read_dir(r.p("var/lib/imvscan/reports")).unwrap().next().is_none());
}

// ---------------------------------------------------------------------------------------------
// Containers: NOT_UNPACKED, counted, cached, not exit-relevant
// ---------------------------------------------------------------------------------------------

fn containers(r: &Root) -> Vec<(&'static str, &'static str)> {
    let mut tar = vec![0u8; 1024];
    tar[..8].copy_from_slice(b"file.txt");
    tar[257..263].copy_from_slice(b"ustar\0");
    let items: Vec<(&str, &str, Vec<u8>)> = vec![
        ("tree/a.gz", "gzip", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03compressed".to_vec()),
        ("tree/b.zip", "zip", b"PK\x03\x04\x14\x00\x00\x00\x08\x00deflated".to_vec()),
        ("tree/c.xz", "xz", b"\xfd7zXZ\x00\x00\x04compressed".to_vec()),
        ("tree/d.bz2", "bzip2", b"BZh91AY&SYcompressed".to_vec()),
        ("tree/e.zst", "zstd", b"\x28\xb5\x2f\xfd\x04\x00compressed".to_vec()),
        ("tree/f.7z", "7z", b"7z\xbc\xaf\x27\x1c\x00\x04archive".to_vec()),
        ("tree/g.rar", "rar", b"Rar!\x1a\x07\x01\x00archive".to_vec()),
        ("tree/h.tar", "tar", tar),
    ];
    items
        .into_iter()
        .map(|(p, f, d)| {
            r.w(p, &d);
            (p, f)
        })
        .collect()
}

#[test]
fn containers_are_not_unpacked_and_counted_without_changing_the_exit_code() {
    let r = Root::new("containers");
    r.w("rules/local.ndb", eicar_rule().as_bytes());
    r.w("tree/clean.txt", b"clean, and not a container");
    let items = containers(&r);

    let (c, v, e) = r.scan_dev(&["--all"], "tree");
    assert_eq!(c, 0, "unpacked containers do not change the exit code: {e} {v:#}");
    assert_eq!(v["result"], "COMPLETE_NO_MATCH");
    assert_eq!(v["counts"]["files_incomplete"], 0);
    for (p, format) in &items {
        let f = file(&v, p.trim_start_matches("tree"));
        assert_eq!(f["coverage"], "NOT_UNPACKED", "{p}: a separate category, not PARTIAL: {f}");
        assert_eq!(f["verdict"], "NOT_EVALUATED", "{p}: never NO_MATCH: {f}");
        assert_eq!(f["reasons"], json!([{ "container_not_unpacked": format }]), "{p}: {f}");
    }
    assert_eq!(file(&v, "/clean.txt")["coverage"], "COMPLETE");
    let dc = &v["detection_coverage"];
    assert_eq!(dc["coverage"], "NOT_UNPACKED", "{dc:#}");
    assert_eq!(dc["files_partial"], 0);
    assert_eq!(dc["by_reason"], json!({}));
    assert_eq!(dc["containers_not_unpacked"], 8);
    assert_eq!(
        dc["containers_by_format"],
        json!({ "gzip": 1, "zip": 1, "xz": 1, "bzip2": 1, "zstd": 1, "7z": 1, "rar": 1, "tar": 1 }),
        "{dc:#}"
    );
    assert_eq!(v["counts"]["by_reason"]["container_not_unpacked"], 8, "{v:#}");

    // Without --all they are counted and listed in the coverage block, not in `files`.
    let (_, v, _) = r.scan_dev(&[], "tree");
    assert_eq!(v["files"], json!([]), "{v:#}");
    assert_eq!(v["detection_coverage"]["container_paths"].as_array().unwrap().len(), 8);
    let rules = r.s("rules");
    let tree = r.s("tree");
    let (_, out, _) = r.raw(&["scan", "--format", "human", "--rules", &rules, &tree]);
    assert!(out.contains("8 container(s) not unpacked (counted separately, not incomplete)"), "{out}");
    assert!(!out.contains("PARTIAL"), "{out}");
    assert!(!out.contains("complete coverage"), "{out}");

    // A size limit is still a real incompleteness (exit 2), unlike an unpacked container.
    r.w("tree/big.bin", &vec![b'x'; 4096]);
    let (c, v, _) = r.scan_dev(&["--max-body-size", "1024"], "tree");
    assert_eq!(c, 2, "{v:#}");
    assert_eq!(v["counts"]["files_incomplete"], 1, "{v:#}");
    fs::remove_file(r.p("tree/big.bin")).unwrap();

    // The outer bytes are still scanned: a stored archive with a raw detection is DETECTED
    // and NOT_UNPACKED at the same time.
    r.w("tree/stored.zip", &[b"PK\x03\x04\x0a\x00\x00\x00\x00\x00".as_slice(), &eicar()].concat());
    let (c, v, _) = r.scan_dev(&[], "tree");
    assert_eq!(c, 1, "{v:#}");
    let f = file(&v, "/stored.zip");
    assert_eq!((f["verdict"].clone(), f["coverage"].clone()), (json!("DETECTED"), json!("NOT_UNPACKED")), "{f}");
}

#[test]
fn container_results_are_cached_and_reused_as_not_unpacked() {
    let r = Root::new("cache");
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    r.w("tree/a.gz", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03compressed");
    r.w("tree/clean.txt", b"clean");
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let scan = |r: &Root, round: &str| -> Value {
        let (c, v, e) = r.run(&["scan", "--all", &r.s("tree")]);
        assert_eq!(c, 0, "{round}: {e}");
        let f = file(&v, "/a.gz");
        assert_eq!(f["coverage"], "NOT_UNPACKED", "{round}: {f}");
        assert_eq!(f["reasons"], json!([{ "container_not_unpacked": "gzip" }]), "{round}: {f}");
        assert_eq!(v["detection_coverage"]["containers_not_unpacked"], 1, "{round}: {v:#}");
        v
    };
    let v = scan(&r, "first scan");
    assert!(file(&v, "/a.gz").get("cache").is_none());
    // The second scan reuses the cached container result (the file is not read) and keeps
    // its category.
    let v = scan(&r, "cached rescan");
    assert_eq!(file(&v, "/a.gz")["cache"], "hit", "{v:#}");
    assert_eq!(file(&v, "/clean.txt")["cache"], "hit", "{v:#}");
    assert_eq!(v["metrics"]["bytes_read"], 0, "nothing re-read: {v:#}");
    // The stored record names the container; an older binary, which expects a plain array of
    // findings, cannot decode it and rescans instead of serving it as COMPLETE.
    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    let payload: String =
        db.query_row("SELECT findings FROM cache WHERE path = ?1", [r.s("tree/a.gz").into_bytes()], |x| x.get(0)).unwrap();
    let stored: Value = serde_json::from_str(&payload).unwrap();
    let php = imvscan::intel::php::Php::NoCode.stored();
    assert_eq!(stored, json!({ "findings": [], "not_unpacked": "gzip", "php": php }), "{payload}");
    assert!(serde_json::from_str::<Vec<imvscan::model::Finding>>(&payload).is_err());
    drop(db);

    // A record written by a binary with the previous result semantics (fingerprints of the
    // running engine "<version>+rs1", findings stored as a plain array, i.e. COMPLETE) is
    // never reused: the container is read again and reported NOT_UNPACKED.
    let m: imvscan::generation::GenManifest =
        serde_json::from_slice(&fs::read(r.p("var/lib/imvscan/signatures/generations/000001/manifest.json")).unwrap()).unwrap();
    let old = imvscan::generation::fingerprints_for(&m, 8 * 1024 * 1024, &format!("{}+rs1", env!("CARGO_PKG_VERSION")));
    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    let n = db
        .execute(
            "UPDATE cache SET hash_fp = ?1, body_fp = ?2, yara_fp = ?3, findings = '[]' WHERE path = ?4",
            rusqlite::params![old.hash, old.body, old.yara, r.s("tree/a.gz").into_bytes()],
        )
        .unwrap();
    assert_eq!(n, 1);
    drop(db);
    let v = scan(&r, "after an old-semantics record");
    assert!(file(&v, "/a.gz").get("cache").is_none(), "an old record is never reused: {v:#}");
}

// ---------------------------------------------------------------------------------------------
// Packages, ar, cpio and ELF compressed sections: NOT_UNPACKED, like containers
// ---------------------------------------------------------------------------------------------

fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = b"!<arch>\n".to_vec();
    for (name, data) in members {
        b.extend(format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, 100644, data.len()).into_bytes());
        b.extend_from_slice(data);
        if !data.len().is_multiple_of(2) {
            b.push(b'\n');
        }
    }
    b
}

/// Minimal little-endian ELF64 with one section (`name`, `flags`, 16 bytes of content)
/// plus the null section and `.shstrtab`; the section header table is last.
fn elf64(name: &str, flags: u64) -> Vec<u8> {
    let names = [b"\0".as_slice(), name.as_bytes(), b"\0.shstrtab\0"].concat();
    let mut b = vec![0u8; 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let strtab = b.len();
    b.extend_from_slice(&names);
    let content = b.len();
    b.extend_from_slice(&[0xaa; 16]);
    while !b.len().is_multiple_of(8) {
        b.push(0);
    }
    let shoff = b.len();
    b.resize(shoff + 3 * 64, 0);
    let put = |b: &mut Vec<u8>, off: usize, v: &[u8]| b[off..off + v.len()].copy_from_slice(v);
    put(&mut b, 0x28, &(shoff as u64).to_le_bytes());
    put(&mut b, 0x3a, &64u16.to_le_bytes());
    put(&mut b, 0x3c, &3u16.to_le_bytes());
    put(&mut b, 0x3e, &2u16.to_le_bytes());
    // (sh_name, sh_type, sh_flags, sh_offset, sh_size) of sections 1 and 2.
    for (i, (nm, ty, fl, off, size)) in
        [(1u32, 1u32, flags, content, 16usize), (2 + name.len() as u32, 3, 0, strtab, names.len())].into_iter().enumerate()
    {
        let o = shoff + (i + 1) * 64;
        put(&mut b, o, &nm.to_le_bytes());
        put(&mut b, o + 4, &ty.to_le_bytes());
        put(&mut b, o + 8, &fl.to_le_bytes());
        put(&mut b, o + 24, &(off as u64).to_le_bytes());
        put(&mut b, o + 32, &(size as u64).to_le_bytes());
    }
    b
}

fn packages(r: &Root) -> Vec<(&'static str, &'static str)> {
    let mut rpm = b"\xed\xab\xee\xdb\x03\x00\x00\x00".to_vec();
    rpm.resize(96, 0);
    rpm.extend_from_slice(b"\x8e\xad\xe8\x01payload");
    let mut cpio = b"070701".to_vec();
    cpio.extend_from_slice(&[b'0'; 104]);
    cpio.extend_from_slice(b"TRAILER!!!\0");
    let items: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "tree/p.deb",
            "deb",
            ar(&[("debian-binary", b"2.0\n"), ("control.tar.xz", b"\xfd7zXZ\x00ctl"), ("data.tar.zst", b"\x28\xb5\x2f\xfddata")]),
        ),
        ("tree/p.rpm", "rpm", rpm),
        ("tree/libx.a", "ar", ar(&[("/", b"\0\0\0\0"), ("x.o/", &elf64(".text", 0x6))])),
        ("tree/initrd.cpio", "cpio", cpio),
        ("tree/shf.so", "elf-compressed-sections", elf64(".debug_info", 0x800)),
        ("tree/zdebug.o", "elf-compressed-sections", elf64(".zdebug_info", 0)),
    ];
    items
        .into_iter()
        .map(|(p, f, d)| {
            r.w(p, &d);
            (p, f)
        })
        .collect()
}

#[test]
fn packages_archives_and_compressed_elf_sections_are_not_unpacked() {
    let r = Root::new("packages");
    r.w("rules/local.ndb", eicar_rule().as_bytes());
    r.w("tree/plain.elf", &elf64(".debug_info", 0));
    let items = packages(&r);

    let (c, v, e) = r.scan_dev(&["--all"], "tree");
    assert_eq!(c, 0, "not-unpacked content does not change the exit code: {e} {v:#}");
    assert_eq!(v["result"], "COMPLETE_NO_MATCH");
    for (p, format) in &items {
        let f = file(&v, p.trim_start_matches("tree"));
        assert_eq!(f["coverage"], "NOT_UNPACKED", "{p}: never COMPLETE: {f}");
        assert_eq!(f["verdict"], "NOT_EVALUATED", "{p}: never NO_MATCH: {f}");
        assert_eq!(f["reasons"], json!([{ "container_not_unpacked": format }]), "{p}: {f}");
    }
    let f = file(&v, "/plain.elf");
    assert_eq!((f["verdict"].clone(), f["coverage"].clone()), (json!("NO_MATCH"), json!("COMPLETE")), "a normal ELF stays COMPLETE: {f}");
    assert!(f.get("reasons").is_none(), "{f}");
    let dc = &v["detection_coverage"];
    assert_eq!(dc["containers_not_unpacked"], 6, "{dc:#}");
    assert_eq!(dc["containers_by_format"], json!({ "deb": 1, "rpm": 1, "ar": 1, "cpio": 1, "elf-compressed-sections": 2 }), "{dc:#}");
}

fn documents(r: &Root) -> Vec<(&'static str, &'static str)> {
    let padded = |magic: &[u8]| [magic, &[0u8; 64][..]].concat();
    let items: Vec<(&str, &str, Vec<u8>)> = vec![
        ("tree/a.woff", "woff", padded(b"wOFF")),
        ("tree/b.woff2", "woff2", padded(b"wOF2")),
        ("tree/paper.pdf", "pdf", b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\nx\x9c\nendstream\n%%EOF\n".to_vec()),
        ("tree/shifted.pdf", "pdf", b"anything\n%PDF-1.4\n%%EOF\n".to_vec()),
        ("tree/table.xls", "ole2", padded(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")),
    ];
    items
        .into_iter()
        .map(|(p, f, d)| {
            r.w(p, &d);
            (p, f)
        })
        .collect()
}

/// PDF, OLE2 and web fonts: known, not looked into, so never COMPLETE. The exit code stays, a rule still
/// finds what the outer bytes show, and the fonts stand last in the list.
#[test]
fn documents_and_fonts_are_not_unpacked_and_a_detection_in_them_stays() {
    let r = Root::new("documents");
    r.w("rules/local.ndb", eicar_rule().as_bytes());
    r.w("tree/about.txt", b"A PDF begins with %PDF-1.4, a font with wOFF");
    let items = documents(&r);
    let (c, v, e) = r.scan_dev(&["--all"], "tree");
    assert_eq!(c, 0, "not-unpacked content does not change the exit code: {e} {v:#}");
    assert_eq!((&v["result"], &v["counts"]["files_incomplete"]), (&json!("COMPLETE_NO_MATCH"), &json!(0)));
    for (p, format) in &items {
        let f = file(&v, p.trim_start_matches("tree"));
        assert_eq!((&f["coverage"], &f["verdict"]), (&json!("NOT_UNPACKED"), &json!("NOT_EVALUATED")), "{p}: {f}");
        assert_eq!(f["reasons"], json!([{ "container_not_unpacked": format }]), "{p}: {f}");
    }
    assert_eq!(file(&v, "/about.txt")["coverage"], "COMPLETE", "words about a format are not the format");
    let dc = &v["detection_coverage"];
    assert_eq!((&dc["coverage"], &dc["containers_not_unpacked"]), (&json!("NOT_UNPACKED"), &json!(5)), "{dc:#}");
    assert_eq!(dc["containers_by_format"], json!({ "ole2": 1, "pdf": 2, "woff": 1, "woff2": 1 }), "{dc:#}");
    let paths = dc["container_paths"].as_array().unwrap().iter();
    let listed: Vec<_> = paths.map(|p| p.as_str().unwrap().rsplit('/').next().unwrap()).collect();
    assert_eq!(listed, ["paper.pdf", "shifted.pdf", "table.xls", "a.woff", "b.woff2"]);

    for (p, _) in &items {
        let old = fs::read(r.p(p)).unwrap();
        r.w(p, &[&old[..], &eicar()].concat());
    }
    let (c, v, _) = r.scan_dev(&[], "tree");
    assert_eq!(c, 1, "{v:#}");
    for (p, _) in &items {
        let f = file(&v, p.trim_start_matches("tree"));
        assert_eq!((&f["verdict"], &f["coverage"]), (&json!("DETECTED"), &json!("NOT_UNPACKED")), "{p}: {f}");
    }
}

/// The detection change is a result-semantics change: a COMPLETE result that a binary with
/// the previous result semantics stored for a .deb or an ELF with compressed sections is not
/// reused after the upgrade; the file is read again and reported NOT_UNPACKED.
#[test]
fn complete_results_from_the_previous_semantics_are_not_reused_for_newly_recognised_files() {
    old_complete_results_are_not_reused("upgrade", packages, 3);
}

/// The same for the formats that semantics 10 recognises.
#[test]
fn complete_results_for_documents_and_fonts_are_not_reused() {
    old_complete_results_are_not_reused("upgrade-documents", documents, 9);
}

fn old_complete_results_are_not_reused(tag: &str, files: fn(&Root) -> Vec<(&'static str, &'static str)>, semantics: u32) {
    let r = Root::new(tag);
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    let items = files(&r);
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let (c, v, e) = r.run(&["scan", "--all", &r.s("tree")]);
    assert_eq!(c, 0, "{e}");
    for (p, _) in &items {
        assert_eq!(file(&v, p.trim_start_matches("tree"))["coverage"], "NOT_UNPACKED", "{v:#}");
    }

    // Rewrite every record as the previous binary ("<version>+rs" and its number) stored it: a plain
    // findings array (COMPLETE) under that binary's fingerprints.
    let m: imvscan::generation::GenManifest =
        serde_json::from_slice(&fs::read(r.p("var/lib/imvscan/signatures/generations/000001/manifest.json")).unwrap()).unwrap();
    let old = imvscan::generation::fingerprints_for(&m, 8 * 1024 * 1024, &format!("{}+rs{semantics}", env!("CARGO_PKG_VERSION")));
    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    let n = db
        .execute(
            "UPDATE cache SET hash_fp = ?1, body_fp = ?2, yara_fp = ?3, findings = '[]'",
            rusqlite::params![old.hash, old.body, old.yara],
        )
        .unwrap();
    assert_eq!(n, items.len());
    drop(db);

    let (c, v, e) = r.run(&["scan", "--all", &r.s("tree")]);
    assert_eq!(c, 0, "{e}");
    for (p, format) in &items {
        let f = file(&v, p.trim_start_matches("tree"));
        assert!(f.get("cache").is_none(), "{p}: an old COMPLETE record is never reused: {f}");
        assert_eq!(f["coverage"], "NOT_UNPACKED", "{p}: {f}");
        assert_eq!(f["reasons"], json!([{ "container_not_unpacked": format }]), "{p}: {f}");
    }
}

// ---------------------------------------------------------------------------------------------
// report health: verdict and coverage together
// ---------------------------------------------------------------------------------------------

#[test]
fn health_shows_detected_and_partial_coverage_together() {
    let r = Root::new("health");
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    r.w("tree/eicar.com", &eicar());
    r.w("tree/big.bin", &vec![b'x'; 4096]);
    r.w("tree/a.gz", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03compressed");
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let named = |r: &Root, name: &str| -> Value {
        let (_, v, _) = r.run(&["report", "health", "--json"]);
        v["checks"].as_array().unwrap().iter().find(|c| c["check"] == name).cloned().unwrap_or(Value::Null)
    };
    let last = |r: &Root| named(r, "last_completed_scan");
    let complete_metric = |r: &Root| -> String {
        let prom = fs::read_to_string(r.p("var/lib/imvscan/metrics/imvscan.prom")).unwrap();
        prom.lines().find(|l| l.starts_with("imvscan_last_scan_complete ")).unwrap_or("").to_string()
    };

    // DETECTED with one file over the body limit (PARTIAL): both are shown.
    let (c, v, e) = r.run(&["scan", "--max-body-size", "1024", &r.s("tree")]);
    assert_eq!(c, 1, "{e}");
    assert_eq!(v["counts"]["files_incomplete"], 1, "{v:#}");
    let chk = last(&r);
    let detail = chk["detail"].as_str().unwrap();
    assert!(detail.ends_with("DETECTED (coverage PARTIAL: 1 files incomplete)"), "{chk}");
    assert!(!detail.contains("complete coverage"), "{chk}");
    // First scan of these roots: no baseline, so the incomplete coverage is informational
    // (NO_BASELINE), shown but not a warning; a later new or increased reason warns.
    assert_eq!(chk["level"], "info", "incomplete coverage is judged like INCOMPLETE: {chk}");
    let (_, out, _) = r.raw(&["report", "health"]);
    assert!(out.contains("DETECTED (coverage PARTIAL: 1 files incomplete)"), "{out}");
    assert_eq!(complete_metric(&r), "imvscan_last_scan_complete 0", "DETECTED with incomplete files is not complete coverage");
    // Unpacked containers are shown as a count, without changing the level.
    let chk = named(&r, "containers_not_unpacked");
    assert!(chk["detail"].as_str().unwrap().contains(": 1 containers not unpacked (gzip 1)"), "{chk}");
    assert_eq!(chk["level"], "ok", "{chk}");

    // DETECTED with every file fully scanned.
    let (c, _, _) = r.run(&["scan", &r.s("tree")]);
    assert_eq!(c, 1);
    let chk = last(&r);
    assert!(chk["detail"].as_str().unwrap().ends_with("DETECTED (no file incomplete)"), "{chk}");
    assert_eq!(chk["level"], "ok");
    assert_eq!(complete_metric(&r), "imvscan_last_scan_complete 1");
    let (c, v, _) = r.run(&["report", "health", "--json"]);
    assert_eq!((c, v["status"].clone()), (0, json!("ok")), "not-unpacked containers never change the health level: {v:#}");
}

// ---------------------------------------------------------------------------------------------
// Incomplete reasons: per-reason counts; health warns only when a reason is new or grew
// since the scan before. Exit codes are unchanged.
// ---------------------------------------------------------------------------------------------

#[test]
fn incomplete_reasons_are_counted_and_health_warns_only_on_change() {
    let r = Root::new("reasons");
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    r.w("tree/small.txt", b"clean");
    r.w("tree/big1.bin", &vec![b'x'; 4096]);
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let scan = |r: &Root, limit: &str| -> (i32, Value) {
        let (c, v, e) = r.run(&["scan", "--max-body-size", limit, &r.s("tree")]);
        assert!(c == 2, "incomplete, nothing detected: exit 2 unchanged: {c} {e}");
        (c, v)
    };
    let health = |r: &Root| -> (Value, Value) {
        let (c, v, e) = r.run(&["report", "health", "--json"]);
        assert_eq!(c, 0, "{e} {v:#}");
        let chk = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "incomplete_reasons").cloned().unwrap_or(Value::Null);
        (v, chk)
    };
    let prom = |r: &Root| -> String { fs::read_to_string(r.p("var/lib/imvscan/metrics/imvscan.prom")).unwrap() };
    let sample = |text: &str, series: &str| -> Option<f64> {
        text.lines().find_map(|l| l.strip_prefix(series).and_then(|v| v.strip_prefix(' ')).and_then(|v| v.parse().ok()))
    };

    // 1. First scan: one size_limit file. Every reason key is present in the report.
    let (_, v) = scan(&r, "1024");
    let by = &v["counts"]["incomplete_by_reason"];
    assert_eq!(by.as_object().map(|m| m.len()), Some(imvscan::model::INCOMPLETE_REASONS.len()), "fixed reason set, zeros included: {by}");
    assert_eq!((by["size_limit"].clone(), by["permission_denied"].clone()), (json!(1), json!(0)), "{by}");
    assert_eq!(v["schema_version"], imvscan::reporting::REPORT_SCHEMA_VERSION);
    let first = v["scan_id"].as_str().unwrap().to_string();
    // No previous comparable scan: NO_BASELINE, informational (never a warning); health OK.
    let (h, chk) = health(&r);
    assert_eq!(chk["level"], "info", "{chk}");
    assert!(chk["detail"].as_str().unwrap().contains("NO_BASELINE"), "{chk}");
    assert_eq!(h["incomplete"]["baseline"], "NO_BASELINE", "{h:#}");
    assert_eq!(h["incomplete"]["previous_scan_id"], Value::Null, "{h:#}");
    assert_eq!(h["incomplete"]["increases"], json!([]));
    let last = h["checks"].as_array().unwrap().iter().find(|c| c["check"] == "last_completed_scan").unwrap();
    assert_eq!(last["level"], "info", "{last}");
    assert_eq!(h["status"], "ok", "info does not change the status: {h:#}");
    let (_, out, _) = r.raw(&["report", "health"]);
    assert!(out.contains("[INFO ] incomplete_reasons"), "{out}");
    let p = prom(&r);
    assert_eq!(sample(&p, "imvscan_last_scan_files_incomplete_by_reason{reason=\"size_limit\"}"), Some(1.0), "{p}");
    assert_eq!(sample(&p, "imvscan_last_scan_incomplete_increase{reason=\"size_limit\"}"), Some(0.0), "no baseline, no increase: {p}");
    assert_eq!(sample(&p, "imvscan_last_scan_incomplete_baseline"), Some(0.0), "{p}");

    // 2. Same roots, same policy, same reasons: stable, no warning, health OK.
    let (_, v) = scan(&r, "1024");
    assert_eq!(v["counts"]["incomplete_by_reason"]["size_limit"], 1);
    let (h, chk) = health(&r);
    assert_eq!(chk["level"], "ok", "stable known reasons do not warn: {chk}");
    assert_eq!(h["incomplete"]["previous_scan_id"], json!(first), "{h:#}");
    assert_eq!(h["incomplete"]["baseline"], "PREVIOUS_SCAN", "{h:#}");
    assert_eq!(h["incomplete"]["increases"], json!([]));
    let last = h["checks"].as_array().unwrap().iter().find(|c| c["check"] == "last_completed_scan").unwrap();
    assert_eq!(last["level"], "ok", "{last}");
    assert!(last["detail"].as_str().unwrap().contains("INCOMPLETE: some files were not fully checked"), "never shown as complete: {last}");
    assert_eq!(h["status"], "ok", "{h:#}");
    let p = prom(&r);
    assert_eq!(sample(&p, "imvscan_last_scan_incomplete_increase{reason=\"size_limit\"}"), Some(0.0), "{p}");
    assert_eq!(sample(&p, "imvscan_last_scan_incomplete_baseline"), Some(1.0), "{p}");
    assert_eq!(sample(&p, "imvscan_files_incomplete_by_reason_total{reason=\"size_limit\"}"), Some(2.0), "{p}");
    let (_, out, _) = r.raw(&["scan", "--format", "human", "--max-body-size", "1024", &r.s("tree")]);
    assert!(out.contains("Incomplete : 1 file(s) (size_limit 1)"), "{out}");

    // 3. One more file over the limit: the count increased, so health warns.
    r.w("tree/big2.bin", &vec![b'y'; 4096]);
    scan(&r, "1024");
    let (_, chk) = health(&r);
    assert_eq!(chk["level"], "warn", "{chk}");
    assert!(chk["detail"].as_str().unwrap().contains("size_limit 1 -> 2"), "{chk}");
    assert_eq!(sample(&prom(&r), "imvscan_last_scan_incomplete_increase{reason=\"size_limit\"}"), Some(1.0));
    scan(&r, "1024");
    assert_eq!(health(&r).1["level"], "ok", "stable again");

    // 4. A different policy (body-size limit) is not comparable with the scans above.
    scan(&r, "2048");
    let (h, chk) = health(&r);
    assert_eq!(chk["level"], "info", "changed policy: NO_BASELINE, not a warning: {chk}");
    assert_eq!(h["incomplete"]["baseline"], "NO_BASELINE", "{h:#}");
    assert_eq!(h["incomplete"]["previous_scan_id"], Value::Null, "other policy is never the baseline: {h:#}");

    // 5. A new reason (unreadable file) warns; the size_limit count stays known.
    if not_root(&r) {
        scan(&r, "2048");
        let f = r.w("tree/secret.bin", b"secret");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
        let (_, v) = scan(&r, "2048");
        assert_eq!(v["counts"]["incomplete_by_reason"]["permission_denied"], 1, "{:#}", v["counts"]);
        let (h, chk) = health(&r);
        assert_eq!(chk["level"], "warn", "{chk}");
        assert_eq!(h["incomplete"]["increases"], json!([{ "reason": "permission_denied", "previous": 0, "current": 1 }]), "{h:#}");
        scan(&r, "2048");
        assert_eq!(health(&r).1["level"], "ok", "a known unreadable file that stays unreadable does not warn again");
    }
}

// ---------------------------------------------------------------------------------------------
// Coverage is a dimension separate from the verdict, everywhere a scan is shown or counted
// ---------------------------------------------------------------------------------------------

#[test]
fn a_detection_never_makes_a_partial_scan_count_as_complete() {
    let r = Root::new("dimension");
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    r.w("tree/eicar.com", &eicar());
    r.w("tree/big.bin", &vec![b'x'; 4096]);
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let metric = |name: &str| -> Option<f64> {
        let prom = fs::read_to_string(r.p("var/lib/imvscan/metrics/imvscan.prom")).unwrap();
        prom.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
    };
    let json = |args: &[&str]| -> Value {
        let (c, v, e) = r.run(args);
        assert_eq!(c, 0, "{args:?}: {e}");
        v
    };
    let views: [&[&str]; 3] = [&["report", "latest", "--json"], &["report", "detections", "--json"], &["report", "coverage", "--json"]];

    // The only scan so far detected something and left a file incomplete: no scan with
    // complete coverage exists, and every view says PARTIAL next to DETECTED.
    let (c, v, e) = r.run(&["scan", "--max-body-size", "1024", &r.s("tree")]);
    assert_eq!((c, v["result"].clone()), (1, json!("DETECTED")), "{e}");
    assert_eq!(metric("imvscan_last_scan_complete"), Some(0.0));
    assert_eq!(metric("imvscan_last_successful_scan_timestamp_seconds"), None, "a partial scan is not a complete one");
    assert!(metric("imvscan_last_scan_timestamp_seconds").is_some(), "the scan itself is recorded");
    for a in views {
        let v = json(a);
        assert_eq!(v["file_coverage"], "PARTIAL", "{a:?}: {v:#}");
        let text = v["verdict"].as_str().unwrap();
        assert!(text.starts_with("DETECTED") && text.contains("coverage PARTIAL: 1 file(s) incomplete"), "{a:?}: {text}");
        let (_, out, _) = r.raw(&a[..2]);
        assert!(out.contains("coverage PARTIAL: 1 file(s) incomplete"), "{a:?}: {out}");
    }
    assert_eq!(json(&["report", "coverage", "--json"])["complete"], false);
    let st = json(&["status", "--json"]);
    assert_eq!(st["last_completed_scan"]["file_coverage"], "PARTIAL", "{st:#}");
    let (_, out, _) = r.raw(&["status"]);
    assert!(out.contains("coverage PARTIAL: 1 file(s) incomplete"), "{out}");
    let s = json(&["stats", "--json"]);
    assert_eq!(s["security_results"]["detected"], 1, "{s:#}");
    assert_eq!(s["file_coverage"], json!({ "complete": 0, "partial": 1, "unknown": 0 }), "{s:#}");
    for cmd in [&["report", "health"][..], &["doctor"][..]] {
        let (_, out, _) = r.raw(cmd);
        assert!(out.contains("DETECTED (coverage PARTIAL: 1 files incomplete)"), "{cmd:?}: {out}");
        assert!(!out.contains("complete coverage"), "{cmd:?}: {out}");
    }

    // The same detection with every file scanned: complete, still DETECTED.
    let (c, _, _) = r.run(&["scan", &r.s("tree")]);
    assert_eq!(c, 1);
    assert_eq!(metric("imvscan_last_scan_complete"), Some(1.0));
    assert_eq!(metric("imvscan_last_successful_scan_timestamp_seconds"), metric("imvscan_last_scan_timestamp_seconds"));
    for a in views {
        let v = json(a);
        assert_eq!((v["file_coverage"].clone(), v["result"].clone()), (json!("COMPLETE"), json!("DETECTED")), "{a:?}: {v:#}");
        assert!(v["verdict"].as_str().unwrap().contains("no file incomplete"), "{a:?}: {v:#}");
    }
    assert_eq!(json(&["stats", "--json"])["file_coverage"], json!({ "complete": 1, "partial": 1, "unknown": 0 }));
}

// ---------------------------------------------------------------------------------------------
// The result line names received rules that were not executed
// ---------------------------------------------------------------------------------------------

#[test]
fn the_result_line_names_rules_that_were_not_executed() {
    let r = Root::new("resultline");
    r.w("rules/local.ndb", format!("{}garbage-without-fields\n", eicar_rule()).as_bytes());
    r.w("rules/extra.cdb", b"Deferred.One;Engine:51-255,Target:0;0;41414141\nDeferred.Two;Engine:51-255,Target:0;0;42424242\n");
    r.w("tree/clean.txt", b"clean");
    let (rules, tree) = (r.s("rules"), r.s("tree"));
    let result_line = |extra: &[&str], want: i32| -> String {
        let mut a = vec!["scan", "--format", "human", "--rules", &rules];
        a.extend_from_slice(extra);
        a.push(&tree);
        let (c, out, e) = r.raw(&a);
        assert_eq!(c, want, "{e}");
        let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("Result     :")).collect();
        assert_eq!(lines.len(), 1, "{out}");
        lines[0].to_string()
    };
    let gap = "3 of 4 received rules NOT executed (formats: cdb, ndb)";
    // Nothing matched: exit 0 is unchanged, but the line does not claim complete coverage.
    let l = result_line(&[], 0);
    assert!(l.contains(gap) && !l.contains("complete coverage"), "{l}");
    // INCOMPLETE and DETECTED name the gap too.
    r.w("tree/big.bin", &vec![b'x'; 4096]);
    let l = result_line(&["--max-body-size", "1024"], 2);
    assert!(!l.contains("NO MATCH") && l.contains(gap), "{l}");
    r.w("tree/eicar.com", &eicar());
    let l = result_line(&[], 1);
    assert!(l.contains("DETECTED") && l.contains(gap), "{l}");
    let l = result_line(&["--max-body-size", "1024"], 1);
    assert!(l.contains("coverage PARTIAL: 1 file(s) incomplete") && l.contains(gap), "{l}");
    // Every received rule active: no gap is named.
    fs::remove_file(r.p("rules/extra.cdb")).unwrap();
    r.w("rules/local.ndb", eicar_rule().as_bytes());
    let l = result_line(&[], 1);
    assert!(!l.contains("NOT executed"), "{l}");
}

// ---------------------------------------------------------------------------------------------
// Exit codes: never 0 without signatures, with incomplete files or without a recorded result
// ---------------------------------------------------------------------------------------------

#[test]
fn every_exit_code_has_its_documented_meaning() {
    let r = Root::new("exit");
    r.w("tree/clean.txt", b"clean");
    let tree = r.s("tree");
    // 3: no active generation. No result at all, in either format.
    for f in ["json", "human"] {
        let (c, out, e) = r.raw(&["scan", "--format", f, &tree]);
        assert_eq!(c, 3, "{f}: {e}");
        assert!(out.is_empty(), "{f}: no scan result: {out}");
        assert!(e.contains("there are no active rules"), "{f}: {e}");
    }
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let scan = |extra: &[&str]| -> (i32, Value) {
        let mut a = vec!["scan"];
        a.extend_from_slice(extra);
        a.push(&tree);
        let (c, v, _) = r.run(&a);
        (c, v)
    };
    // 0: every file fully scanned, nothing matched.
    let (c, v) = scan(&[]);
    assert_eq!((c, v["result"].clone(), v["summary"]["file_coverage"].clone()), (0, json!("COMPLETE_NO_MATCH"), json!("COMPLETE")));
    // 2: one file not fully scanned, or a root that does not exist.
    r.w("tree/big.bin", &vec![b'x'; 4096]);
    let (c, v) = scan(&["--max-body-size", "1024"]);
    assert_eq!((c, v["result"].clone(), v["summary"]["file_coverage"].clone()), (2, json!("INCOMPLETE"), json!("PARTIAL")));
    let (c, v, _) = r.run(&["scan", &r.s("missing"), &r.s("tree/clean.txt")]);
    assert_eq!((c, v["result"].clone()), (2, json!("INCOMPLETE")), "{v:#}");
    // 3: nothing to scan, because none of the paths exists.
    let (c, v, _) = r.run(&["scan", &r.s("missing")]);
    assert_eq!((c, v), (3, Value::Null));
    // 1: a detection, with and without complete coverage.
    r.w("tree/eicar.com", &eicar());
    assert_eq!(scan(&[]).0, 1);
    assert_eq!(scan(&["--max-body-size", "1024"]).0, 1);
    fs::remove_file(r.p("tree/eicar.com")).unwrap();
    // 4: nothing matched, but the state database is unusable, so nothing was recorded. The
    // human report shows the code the process ends with, not a 0.
    fs::write(r.p("var/lib/imvscan/db/state.sqlite"), b"not a database, only text, longer than a header").unwrap();
    for f in ["-wal", "-shm"] {
        let _ = fs::remove_file(r.p(&format!("var/lib/imvscan/db/state.sqlite{f}")));
    }
    // The JSON report holds the exit code of the process; the result still says what was found.
    let (c, v) = scan(&[]);
    assert_eq!((c, v["exit_code"].clone(), v["result"].clone()), (4, json!(4), json!("COMPLETE_NO_MATCH")));
    let (c, out, e) = r.raw(&["scan", "--format", "human", &tree]);
    assert_eq!(c, 4, "{e}");
    assert!(out.contains("(exit 4)") && !out.contains("(exit 0)"), "{out}");
    assert!(e.contains("OPERATIONAL FAILURE"), "{e}");
    // Incomplete, unrecorded: 4 in both. A detection keeps 1 in both.
    let (c, v) = scan(&["--max-body-size", "1024"]);
    assert_eq!((c, v["exit_code"].clone(), v["result"].clone()), (4, json!(4), json!("INCOMPLETE")));
    r.w("tree/eicar.com", &eicar());
    let (c, v) = scan(&[]);
    assert_eq!((c, v["exit_code"].clone(), v["result"].clone()), (1, json!(1), json!("DETECTED")));
    assert!(v["state_unavailable"].is_object(), "{v:#}");
}

#[test]
fn a_record_that_cannot_be_committed_gives_the_same_exit_code_in_the_report_and_the_process() {
    let r = Root::new("commit");
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    r.w("tree/clean.txt", b"clean");
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let (c, v, _) = r.run(&["scan", &r.s("tree")]);
    assert_eq!((c, v["exit_code"].clone()), (0, json!(0)), "recorded: unchanged");
    // The database opens, but refuses every completion.
    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse BEFORE UPDATE ON scans WHEN NEW.status = 'complete' BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
    )
    .unwrap();
    drop(db);
    let (c, v, e) = r.run(&["scan", &r.s("tree")]);
    assert_eq!((c, v["exit_code"].clone(), v["result"].clone()), (4, json!(4), json!("COMPLETE_NO_MATCH")), "{e}");
    r.w("tree/eicar.com", &eicar());
    let (c, v, e) = r.run(&["scan", &r.s("tree")]);
    assert_eq!((c, v["exit_code"].clone(), v["result"].clone()), (1, json!(1), json!("DETECTED")), "{e}");
    assert!(e.contains("OPERATIONAL FAILURE"), "{e}");
}

/// The third way to an unrecorded result: an interrupted scan whose record is refused.
#[test]
fn an_interruption_that_cannot_be_recorded_gives_the_same_exit_code_in_the_report_and_the_process() {
    let r = Root::new("interrupt");
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    r.w("tree/clean.txt", b"clean");
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(r.run(&["scan", &r.s("tree")]).0, 0);
    let paths = imvscan::platform::paths::Paths::resolve(Some(&r.0), false).unwrap();
    let config = imvscan::config::Config::default();
    // Cancelled before the first file: deterministic, no signal needed.
    let scan = || {
        let cancel = imvscan::platform::CancelToken::new();
        cancel.request(15);
        let rules = imvscan::scanjob::Rules::Generation(None);
        let roots = vec![r.p("tree")];
        let req = imvscan::scanjob::Request {
            paths: Some(&paths),
            config: &config,
            rules,
            roots,
            full: false,
            all_files: false,
            cms: Default::default(),
            baseline: None,
            duplicates: None,
            observations: false,
            php_analysis: false,
            cancel,
            wait_admission: std::time::Duration::ZERO,
            say: |_| (),
            progress: None,
        };
        let o = imvscan::scanjob::run(req).unwrap();
        (o.exit_code, o.report.exit_code, o.report.result, o.operational_failures.len())
    };
    assert_eq!(scan(), (2, 2, "INCOMPLETE", 0), "recorded: unchanged");
    let db = rusqlite::Connection::open(paths.db_file()).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse BEFORE UPDATE ON scans WHEN NEW.status = 'interrupted' BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
    )
    .unwrap();
    drop(db);
    assert_eq!(scan(), (4, 4, "INCOMPLETE", 1));
}

// ---------------------------------------------------------------------------------------------
// Basic operator report: summary and active providers
// ---------------------------------------------------------------------------------------------

#[test]
fn the_report_starts_with_a_summary_and_lists_the_active_providers() {
    let r = Root::new("providers");
    r.w(
        "usr/share/imvscan/feeds/synth-test.toml",
        b"[provider]\nid = \"synth-test\"\nname = \"Synthetic\"\ncategory = \"commercial\"\nlicense_model = \"byol\"\n\
          [acquisition]\nmethod = \"local-import\"\n[compatibility]\nformats = [\"ndb\", \"cdb\"]\n\
          [policy]\nauthorization_required = true\nredistribution = false\nallow_local_compilation = false\n\
          [retention]\nexpiry_policy = \"provider-defined\"\n",
    );
    r.w(
        "etc/imvscan/feeds.d/synth-test.toml",
        b"[feed]\nenabled = true\n[authorization]\nstatus = \"evaluation\"\nreference = \"TEST-1\"\nexpires = \"2099-12-31\"\nlocal_compilation = true\n",
    );
    r.w("incoming/synth.ndb", format!("Synth.One:0:*:{}\n", hex(b"SYNTH-PROVIDER-MARKER")).as_bytes());
    r.w("incoming/synth.cdb", b"Deferred.One;Engine:51-255,Target:0;0;41414141\n");
    r.w("etc/imvscan/rules.d/local.ndb", eicar_rule().as_bytes());
    r.w("tree/eicar.com", &eicar());
    r.w("tree/clean.txt", b"clean");
    symlink("clean.txt", r.p("tree/link")).unwrap();
    let (c, snap, e) = r.run(&["feeds", "import", "synth-test", &r.s("incoming")]);
    assert_eq!(c, 0, "{e}");
    let (c, _, e) = r.run(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");

    let (c, v, e) = r.run(&["scan", &r.s("tree")]);
    assert_eq!(c, 1, "{e}");
    let sg = &v["signatures"];
    assert_eq!(sg["generation"], v["options"]["generation"], "{sg:#}");
    assert!(sg["created_at"].is_string(), "{sg:#}");
    // Provider order is by id. A value that is not recorded is null, never guessed.
    assert_eq!(
        sg["providers"],
        json!([
            { "provider": "local", "version": null, "version_date": null, "revision": null, "imported_at": null, "rules_received": 1, "rules_active": 1,
              "rules_suppressed": 0, "rules_unsupported": 0, "rules_invalid": 0 },
            { "provider": "synth-test", "version": null, "version_date": null, "revision": snap["id"], "imported_at": snap["imported_at"], "rules_received": 2,
              "rules_active": 1, "rules_suppressed": 0, "rules_unsupported": 1, "rules_invalid": 0 },
        ]),
        "{sg:#}"
    );
    assert_eq!(
        v["summary"],
        json!({ "result": "DETECTED", "file_coverage": "COMPLETE", "files_detected": 1, "files_suspicious": 0, "files_to_review": 1, "files_other_findings": 0, "files_test": 0,
                "findings": 1, "files_scanned": 2, "files_incomplete": 0, "files_skipped": 1, "containers_not_unpacked": 0, "rules_received": 3, "rules_active": 2,
                "rules_not_executed": 1 }),
    );

    let (_, out, _) = r.raw(&["scan", "--format", "human", &r.s("tree")]);
    // The plain summary comes first, then the detected files, then the technical details.
    let details: Vec<&str> = out.lines().skip_while(|l| *l != "DETAILS").collect();
    let top: Vec<&str> = details.iter().skip(1).take(5).copied().collect();
    assert_eq!(
        top,
        [
            "Summary    : DETECTED  (exit 1)  file coverage COMPLETE",
            "  Detections : 1 in 1 file(s)",
            "  Suspicious : 0 file(s)",
            "  Files      : scanned 2  incomplete 0  skipped by policy 1  containers not unpacked 0",
            "  Rules      : active 2 of 3 received  not executed 1",
        ],
        "{out}"
    );
    assert!(
        out.contains("  Provider   : local  version unknown  revision unknown  imported unknown  rules active 1 of 1 received\n"),
        "{out}"
    );
    let synth = format!(
        "  Provider   : synth-test  version unknown  revision {}  imported {}  rules active 1 of 2 received\n",
        snap["id"].as_str().unwrap(),
        snap["imported_at"].as_str().unwrap()
    );
    assert!(out.contains(&synth), "{out}");
}
