// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Output safety tests: escaped human output for hostile names and rule ids, exact JSON, closed stdout pipe keeps result and durable record
// Implements: ADR-043, ADR-011, ADR-044
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test design and implementation
// =============================================================================
//! Output safety: untrusted strings never reach a terminal raw, and a closed stdout pipe
//! ends the process quietly with its own result while the durable record stays correct.
//! Portable mode, synthetic data only.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

static N: AtomicU32 = AtomicU32::new(0);

struct Root(PathBuf);
impl Root {
    fn new(tag: &str) -> Self {
        let r = std::env::temp_dir().join(format!("imvscan-out-{}-{}-{}", std::process::id(), tag, N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(&r).unwrap();
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: impl AsRef<OsStr>, d: &[u8]) -> PathBuf {
        let p = self.0.join(rel.as_ref());
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn cmd(&self, args: &[&OsStr]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1").arg("--root").arg(&self.0).args(args);
        c
    }
    /// (exit code, stdout bytes, stderr text).
    fn raw(&self, args: &[&str]) -> (i32, Vec<u8>, String) {
        let a: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let o = self.cmd(&a).output().unwrap();
        (o.status.code().unwrap_or(-1), o.stdout, String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str]) -> Value {
        let (c, o, e) = self.raw(args);
        assert!(c == 0 || c == 1, "{args:?}: exit {c}: {e}");
        serde_json::from_slice(&o).unwrap_or_else(|x| panic!("{args:?}: {x}: {}", String::from_utf8_lossy(&o)))
    }
    /// Run with stdout connected to a pipe whose read end is already closed: every stdout
    /// write fails with EPIPE (deterministic `| head` that has already exited).
    fn closed_stdout(&self, args: &[&OsStr]) -> (i32, String) {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let o = self.cmd(args).stdout(writer).stderr(Stdio::piped()).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).into())
    }
    /// `sh -c 'imvscan --root R ARGS | head ...'`: the real shell pipeline. Exit status of imvscan.
    fn shell_head(&self, args: &str, head: &str) -> (i32, String, Vec<u8>) {
        let script = format!("\"$1\" --root \"$2\" {args} 2>\"$3\" | {head}; exit \"${{PIPESTATUS[0]}}\"");
        let errf = self.p("stderr.txt");
        let o = Command::new("bash")
            .arg("-c")
            .arg(script)
            .arg("imvscan-test")
            .arg(env!("CARGO_BIN_EXE_imvscan"))
            .arg(&self.0)
            .arg(&errf)
            .env("IMVSCAN_TEST", "1")
            .output()
            .unwrap();
        let err = fs::read_to_string(&errf).unwrap_or_default();
        (o.status.code().unwrap_or(-1), err, o.stdout)
    }
    fn compile(&self) {
        let (c, o, e) = self.raw(&["signatures", "compile"]);
        assert_eq!(c, 0, "compile: {e} {}", String::from_utf8_lossy(&o));
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        // Signature generations are made read-only; restore write access before removal.
        let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&self.0).status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const MARKER: &[u8] = b"IMVSCAN-OUTPUT-SAFETY-MARKER";

/// Raw terminal-active content: C0 (except newline), DEL, C1, bidi/invisible format
/// characters and U+FFFD. None of these may appear in human output.
fn raw_terminal_chars(s: &str) -> Vec<String> {
    s.chars()
        .filter(|&c| {
            let u = c as u32;
            (u < 0x20 && c != '\n')
                || (0x7f..=0x9f).contains(&u)
                || matches!(u, 0x200b..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069 | 0xfeff | 0xfffd)
        })
        .map(|c| format!("U+{:04X}", c as u32))
        .collect()
}

fn assert_terminal_safe(what: &str, out: &[u8]) -> String {
    let s = std::str::from_utf8(out).unwrap_or_else(|_| panic!("{what}: human output is not UTF-8"));
    let bad = raw_terminal_chars(s);
    assert!(bad.is_empty(), "{what}: raw terminal characters {bad:?} in:\n{s}");
    s.to_string()
}

/// Hostile file names (bytes), each holding the marker, with their escaped human form.
fn hostile_names() -> Vec<(Vec<u8>, &'static str)> {
    vec![
        (b"esc\x1b[31mred\x1b[0m.bin".to_vec(), "esc\\x1b[31mred\\x1b[0m.bin"),
        (b"cr\rspoof.bin".to_vec(), "cr\\x0dspoof.bin"),
        (b"bs\x08x.bin".to_vec(), "bs\\x08x.bin"),
        ("bidi\u{202e}nib.exe".as_bytes().to_vec(), "bidi\\u{202e}nib.exe"),
        ("zw\u{200b}sp.bin".as_bytes().to_vec(), "zw\\u{200b}sp.bin"),
        (b"nl\nResult     : CLEAN.bin".to_vec(), "nl\\x0aResult     : CLEAN.bin"),
        (b"back\\slash.bin".to_vec(), "back\\\\slash.bin"),
        (b"lossy\xff.bin".to_vec(), "lossy\\u{fffd}.bin"),
    ]
}

const EVIL_RULE: &str = "Evil\x1b]0;pwned\x07\x1b[2JRule\u{202e}";
const EVIL_RULE_SHOWN: &str = "Evil\\x1b]0;pwned\\x07\\x1b[2JRule\\u{202e}";

fn setup_hostile(r: &Root) {
    r.w("etc/imvscan/rules.d/local.ndb", format!("{EVIL_RULE}:0:*:{}\n", hex(MARKER)).as_bytes());
    for (name, _) in hostile_names() {
        let mut rel = b"tree/".to_vec();
        rel.extend_from_slice(&name);
        r.w(OsStr::from_bytes(&rel), &[b"x ".as_slice(), MARKER].concat());
    }
    r.w("tree/plain.txt", b"clean");
    r.compile();
}

fn tree(r: &Root) -> String {
    r.p("tree").to_str().unwrap().to_string()
}

#[test]
fn hostile_file_names_are_escaped_in_human_scan_and_report_output_and_exact_in_json() {
    let r = Root::new("names");
    setup_hostile(&r);
    let t = tree(&r);

    // JSON scan: exact paths (non-UTF-8 marked lossy).
    let v = r.json(&["scan", "--all", "--format", "json", &t]);
    let paths: Vec<&str> = v["files"].as_array().unwrap().iter().filter_map(|f| f["path"].as_str()).collect();
    for (name, _) in hostile_names() {
        match std::str::from_utf8(&name) {
            Ok(n) => assert!(paths.iter().any(|p| p.ends_with(&format!("/{n}"))), "exact path {n:?} missing: {paths:?}"),
            Err(_) => {
                let f = v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().contains("lossy")).unwrap();
                assert_eq!(f["path_lossy"], true, "{f}");
            }
        }
    }
    assert!(serde_json::to_string(&v).unwrap().contains('\u{202e}'), "bidi stays exact (literal) in JSON");

    // Human scan: escaped forms only; one DETECTED line per hostile file, no injected line.
    let (c, out, err) = r.raw(&["scan", "--all", "--format", "human", &t]);
    assert_eq!(c, 1, "{err}");
    let s = assert_terminal_safe("scan --format human", &out);
    assert_terminal_safe("scan stderr", err.as_bytes());
    for (_, shown) in hostile_names() {
        assert!(s.contains(shown), "escaped {shown:?} missing:\n{s}");
    }
    assert!(s.contains(EVIL_RULE_SHOWN), "escaped rule id missing:\n{s}");
    assert!(s.contains("path not valid UTF-8"), "lossy path not marked:\n{s}");
    assert_eq!(s.lines().filter(|l| l.starts_with("DETECTED")).count(), hostile_names().len(), "{s}");
    assert_eq!(s.lines().filter(|l| l.starts_with("Result")).count(), 1, "a file name injected a line:\n{s}");

    // --output FILE (human) is escaped the same way.
    let of = r.p("human.txt");
    let (c, _, err) = r.raw(&["scan", "--all", "--format", "human", "--output", of.to_str().unwrap(), &t]);
    assert_eq!(c, 1, "{err}");
    assert_terminal_safe("scan --output (human)", &fs::read(&of).unwrap());

    // Report commands (human) over the persisted report; JSON forms stay exact.
    for args in [
        &["report", "detections"][..],
        &["report", "coverage"],
        &["report", "latest"],
        &["report", "list"],
        &["report", "performance"],
        &["report", "feeds"],
        &["report", "health"],
        &["status"],
        &["stats"],
        &["doctor"],
    ] {
        let (_, out, err) = r.raw(args);
        assert_terminal_safe(&format!("{args:?}"), &out);
        assert_terminal_safe(&format!("{args:?} stderr"), err.as_bytes());
    }
    let (_, out, _) = r.raw(&["report", "detections"]);
    let s = String::from_utf8(out).unwrap();
    for (_, shown) in hostile_names() {
        assert!(s.contains(shown), "report detections: escaped {shown:?} missing:\n{s}");
    }
    assert!(s.contains(EVIL_RULE_SHOWN), "report detections: escaped rule id missing:\n{s}");
    assert!(s.contains("path not valid UTF-8"), "report detections: lossy path not marked:\n{s}");
    let d = r.json(&["report", "detections", "--json"]);
    let txt = serde_json::to_string(&d).unwrap();
    assert!(txt.contains("bidi\u{202e}nib.exe") && txt.contains("zw\u{200b}sp.bin"), "report JSON is exact");
    let ids: Vec<&str> = d["files"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| f["findings"].as_array().unwrap())
        .filter_map(|x| x["rule_id"].as_str())
        .collect();
    assert!(ids.iter().all(|i| i.contains(EVIL_RULE)), "rule id exact in JSON: {ids:?}");
}

#[test]
fn rule_id_with_control_characters_is_escaped_in_human_output() {
    let r = Root::new("rule");
    r.w("etc/imvscan/rules.d/local.ndb", format!("{EVIL_RULE}:0:*:{}\n", hex(MARKER)).as_bytes());
    r.w("tree/plain-name.bin", &[b"x ".as_slice(), MARKER].concat());
    r.compile();
    let t = tree(&r);
    let (c, out, err) = r.raw(&["scan", "--all", "--format", "human", &t]);
    assert_eq!(c, 1, "{err}");
    let s = assert_terminal_safe("scan human", &out);
    assert!(s.contains(EVIL_RULE_SHOWN), "{s}");
    let (_, out, _) = r.raw(&["report", "detections"]);
    let s = assert_terminal_safe("report detections", &out);
    assert!(s.contains(EVIL_RULE_SHOWN), "{s}");
}

#[test]
fn control_characters_in_error_messages_are_escaped_on_stderr() {
    let r = Root::new("err");
    // A config value echoed back in an error and an unknown scan id echoed by report show.
    let (c, _, err) = r.raw(&["feeds", "import", "no\x1b[2Jsuch\u{202e}provider", "/nonexistent"]);
    assert_eq!(c, 3, "{err}");
    assert_terminal_safe("feeds import stderr", err.as_bytes());
    assert!(err.contains("no\\x1b[2Jsuch\\u{202e}provider"), "{err}");
    let (c, _, err) = r.raw(&["scan", "--format", "bogus\x1b[31m", "/nonexistent"]);
    assert_eq!(c, 3, "{err}");
    assert_terminal_safe("usage error stderr", err.as_bytes());
    assert!(err.contains("bogus\\x1b[31m"), "{err}");
}

/// Many detected files: large human and JSON output (well beyond a pipe buffer).
fn setup_many(r: &Root, n: usize) {
    r.w("etc/imvscan/rules.d/local.ndb", format!("Out.Safety.Marker:0:*:{}\n", hex(MARKER)).as_bytes());
    for i in 0..n {
        r.w(format!("tree/d{}/file-{i:05}-with-a-longer-name-to-make-output-large.bin", i % 16), &[b"x ".as_slice(), MARKER].concat());
    }
    r.compile();
}

/// The newest scan job is `complete`, its persisted report exists and is the canonical one.
fn assert_durable(r: &Root, scans_before: usize, result: &str) {
    let l = r.json(&["report", "list", "--json"]);
    let rows = l["scans"].as_array().unwrap();
    assert_eq!(rows.len(), scans_before + 1, "a new scan record exists: {l}");
    let row = &rows[0];
    assert_eq!(row["status"], "complete", "job finished in state: {row}");
    assert_eq!(row["result"], result, "{row}");
    let id = row["id"].as_str().unwrap();
    let rep = r.json(&["report", "show", id]);
    assert_eq!(rep["scan_id"], id, "persisted report readable");
    assert_eq!(rep["result"], result);
    let latest = r.json(&["report", "latest", "--json"]);
    assert_eq!(latest["scan_id"], id);
}

fn scans(r: &Root) -> usize {
    let (c, o, _) = r.raw(&["report", "list", "--json"]);
    if c != 0 {
        return 0;
    }
    serde_json::from_slice::<Value>(&o).ok().and_then(|v| v["scans"].as_array().map(Vec::len)).unwrap_or(0)
}

#[test]
fn scan_into_a_closed_pipe_keeps_its_result_and_its_durable_record() {
    let r = Root::new("pipe");
    setup_many(&r, 3000);
    let t = tree(&r);

    // Real shell pipelines.
    for (fmt, head) in [("json", "head -c 10"), ("human", "head -1")] {
        let before = scans(&r);
        let (c, err, out) = r.shell_head(&format!("scan --all --format {fmt} '{t}'"), head);
        assert_eq!(c, 1, "{fmt} | {head}: exit code is the scan result (DETECTED): {err}");
        assert!(err.is_empty(), "{fmt} | {head}: quiet, no panic or failure text: {err}");
        assert!(!out.is_empty() && out.len() <= 4096, "{fmt} | {head}: head got its bytes");
        assert_durable(&r, before, "DETECTED");
    }

    // Deterministic: stdout already closed before the first write.
    for fmt in ["json", "human"] {
        let before = scans(&r);
        let a: Vec<&OsStr> = ["scan", "--all", "--format", fmt, &t].into_iter().map(OsStr::new).collect();
        let (c, err) = r.closed_stdout(&a);
        assert_eq!(c, 1, "{fmt}: {err}");
        assert!(err.is_empty(), "{fmt}: {err}");
        assert_durable(&r, before, "DETECTED");
    }
}

#[test]
fn clean_scan_into_a_closed_pipe_exits_0_not_4() {
    let r = Root::new("clean");
    r.w("etc/imvscan/rules.d/local.ndb", format!("Out.Safety.Marker:0:*:{}\n", hex(MARKER)).as_bytes());
    r.w("tree/a.txt", b"clean");
    r.compile();
    let t = tree(&r);
    let a: Vec<&OsStr> = ["scan", "--all", "--format", "json", &t].into_iter().map(OsStr::new).collect();
    let (c, err) = r.closed_stdout(&a);
    assert_eq!(c, 0, "{err}");
    assert!(err.is_empty(), "{err}");
    assert_durable(&r, 0, "COMPLETE_NO_MATCH");
}

#[test]
fn report_and_other_printers_into_a_closed_pipe_end_quietly() {
    let r = Root::new("report");
    setup_many(&r, 3000);
    let t = tree(&r);
    let (c, _, e) = r.raw(&["scan", "--all", "--format", "json", &t]);
    assert_eq!(c, 1, "{e}");

    // Real shell pipelines over the persisted report.
    for (args, head) in
        [("report detections --json", "head -c 10"), ("report detections", "head -1"), ("report coverage --json", "head -1")]
    {
        let (c, err, out) = r.shell_head(args, head);
        assert_eq!(c, 0, "{args} | {head}: {err}");
        assert!(err.is_empty(), "{args} | {head}: {err}");
        assert!(!out.is_empty());
    }
    // Every printer kind with stdout already closed: no panic text, own exit code.
    for args in [
        &["report", "detections", "--json"][..],
        &["report", "detections"],
        &["report", "list"],
        &["report", "latest"],
        &["report", "health"],
        &["status"],
        &["stats", "--json"],
        &["doctor"],
        &["version"],
        &["paths"],
        &["metrics", "show"],
        &["completion", "bash"],
        &["__generate", "man/imvscan.1"],
        &["__generate", "--list"],
        &["help", "--all"],
        &["help", "--json"],
        &["--help"],
        &["scan", "--help"],
    ] {
        let (want, _, _) = r.raw(args);
        assert!(want <= 3, "{args:?}: exit {want}");
        let a: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let (c, err) = r.closed_stdout(&a);
        assert_eq!(c, want, "{args:?}: own exit code with a closed stdout: {err}");
        assert!(!err.contains("FAILURE") && !err.contains("panic"), "{args:?}: no panic or failure text: {err}");
    }
    // The durable record is untouched by any of it.
    assert_durable(&r, scans(&r) - 1, "DETECTED");
}
