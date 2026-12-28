// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: EICAR test file: exact definition, every other file unchanged, no other detection hidden, separate counts in every output, no contiguous text in the program or the sources
// Implements: ADR-011, ADR-014, ADR-044
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — EICAR test file tests
// =============================================================================
//! The official EICAR test file in a normal scan: recognised by its exact definition, harmless, counted
//! apart, and never a reason to hide anything else. The text is assembled at run time.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

fn eicar() -> Vec<u8> {
    [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat().into_bytes()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Root(PrivateDir);

impl Root {
    /// A portable root whose rules are body rules (name, text), compiled.
    fn new(tag: &str, rules: &[(&str, &[u8])]) -> Self {
        let r = Root(PrivateDir::new(tag));
        let text: String = rules.iter().map(|(n, b)| format!("{n}:0:*:{}\n", hex(b))).collect();
        r.w("etc/imvscan/rules.d/local.ndb", text.as_bytes());
        fs::create_dir_all(r.p("usr/share/imvscan/feeds")).unwrap();
        let (c, _, e) = r.run(&["signatures", "compile"]);
        assert_eq!(c, 0, "{e}");
        r
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, data: &[u8]) {
        fs::create_dir_all(self.p(rel).parent().unwrap()).unwrap();
        fs::write(self.p(rel), data).unwrap();
    }
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
            .arg("--root")
            .arg(self.0.as_os_str())
            .args(args)
            .env_remove("IMVSCAN_ROOT")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .output()
            .unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let (c, o, e) = self.run(args);
        (c, serde_json::from_str(&o).unwrap_or_else(|x| panic!("{args:?}: {x}: {o} {e}")))
    }
    fn scan(&self) -> (i32, Value) {
        self.json(&["scan", "--all", "--format", "json", self.p("tree").to_str().unwrap()])
    }
}

fn file<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with(name)).unwrap_or_else(|| panic!("{name}: {v}"))
}

const OTHER: (&str, &[u8]) = ("Test.Other", b"IMVSCAN-OTHER-MARKER");

#[test]
fn only_the_official_file_is_a_test_file() {
    let r = Root::new("eicar-def", &[OTHER]);
    let e = eicar();
    assert_eq!(e.len(), 68);
    let with = |tail: &[u8]| [&e[..], tail].concat();
    let yes: [(&str, Vec<u8>); 4] = [("y0", with(b"")), ("y1", with(b"\n")), ("y2", with(b" \t\r\n\x1a")), ("y3", with(&[b' '; 60]))];
    let no: [(&str, Vec<u8>); 10] = [
        ("n0", with(&[b' '; 61])), // 129 bytes
        ("n1", with(b"x")),        // other content after it
        ("n2", with(b"\0")),
        ("n3", with(b"\x0b")),           // vertical tab is not allowed
        ("n4", [b" ", &e[..]].concat()), // not at the start
        ("n5", e[..67].to_vec()),        // cut
        ("n6", e.to_ascii_lowercase()),
        ("n7", with(b"\n<?php echo 1;")), // code after it
        ("n8", [b"\xef\xbb\xbf", &e[..]].concat()),
        ("n9", Vec::new()),
    ];
    for (n, b) in yes.iter().chain(&no) {
        r.w(&format!("tree/{n}"), b);
    }
    let (c, v) = r.scan();
    for (n, _) in &yes {
        let f = file(&v, n);
        assert_eq!((f["verdict"].as_str(), f["test_file"]["name"].as_str()), (Some("TEST_FILE"), Some("EICAR")), "{n}: {f}");
        assert!(f["findings"].is_null(), "{f}");
    }
    for (n, _) in &no {
        let f = file(&v, n);
        assert_eq!((f["verdict"].as_str(), f["test_file"].is_null()), (Some("NO_MATCH"), true), "{n}: {f}");
    }
    assert_eq!((c, v["result"].as_str(), v["exit_code"].as_i64()), (1, Some("TEST_FILE"), Some(1)));
    let k = &v["counts"];
    assert_eq!((k["files_test"].as_u64(), k["files_detected"].as_u64(), k["findings"].as_u64()), (Some(4), Some(0), Some(0)));
    assert_eq!(k["detections_by_provider"], serde_json::json!({}));
    // Neither suspicious, although the PHP analysis ran, nor without a detection status.
    let s = &k["detection_status"];
    assert_eq!((k["files_suspicious"].as_u64(), s["test_file"].as_u64(), s["no_detection"].as_u64()), (Some(0), Some(4), Some(10)), "{k}");
    assert_eq!(v["summary"]["files_to_review"], 0);
    let said = v["overview"]["statements"].to_string();
    assert!(said.contains("Detection result: 4 test files (TEST FILE - EICAR), harmless; no rule matched anything else"), "{said}");
}

/// Suspicious code is the result of the scan, also beside a test file and when the test text is in the same file.
#[test]
fn recognition_never_hides_suspicious_code() {
    let r = Root::new("eicar-php", &[OTHER]);
    r.w("tree/a.com", &eicar());
    r.w("tree/b.php", &[&eicar()[..], b"\n<?php eval($_POST[1]);"].concat());
    let (c, v) = r.scan();
    assert_eq!((c, v["result"].as_str()), (1, Some("SUSPICIOUS")));
    assert_eq!((file(&v, "a.com")["verdict"].as_str(), file(&v, "b.php")["verdict"].as_str()), (Some("TEST_FILE"), Some("SUSPICIOUS")));
    assert_eq!((v["counts"]["files_test"].as_u64(), v["counts"]["files_suspicious"].as_u64()), (Some(1), Some(1)));
}

/// A rule for the test file is not a detection; any other rule is one, in the same file and elsewhere.
#[test]
fn recognition_never_hides_another_detection() {
    let r = Root::new("eicar-hide", &[("Vendor.Eicar-Signature", b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"), OTHER]);
    r.w("tree/a.com", &eicar());
    let (c, v) = r.scan();
    let f = file(&v, "a.com");
    assert_eq!((c, f["verdict"].as_str()), (1, Some("TEST_FILE")), "{f}");
    assert_eq!(f["test_file"]["recognised_by"][0]["rule_name"], "Vendor.Eicar-Signature", "shown, not hidden: {f}");
    assert_eq!((v["counts"]["findings"].as_u64(), &v["counts"]["detections_by_provider"]), (Some(0), &serde_json::json!({})));
    // The same rule in a file that is not the test file is an ordinary detection.
    r.w("tree/b.txt", &[b"text ", &eicar()[..]].concat());
    r.w("tree/c.txt", b"IMVSCAN-OTHER-MARKER");
    let (c, v) = r.scan();
    assert_eq!((c, v["result"].as_str()), (1, Some("DETECTED")), "a test file does not replace a detection");
    assert_eq!((file(&v, "b.txt")["verdict"].as_str(), file(&v, "c.txt")["verdict"].as_str()), (Some("DETECTED"), Some("DETECTED")));
    assert_eq!((v["counts"]["files_detected"].as_u64(), v["counts"]["files_test"].as_u64()), (Some(2), Some(1)));

    // A rule for something else that matches the test file keeps it detected and counted.
    let r = Root::new("eicar-other", &[("Test.Generic", b"STANDARD-ANTIVIRUS")]);
    r.w("tree/a.com", &eicar());
    let (c, v) = r.scan();
    let f = file(&v, "a.com");
    assert_eq!((c, f["verdict"].as_str(), v["result"].as_str()), (1, Some("DETECTED"), Some("DETECTED")), "{f}");
    assert_eq!((f["findings"].as_array().unwrap().len(), f["test_file"]["name"].as_str()), (1, Some("EICAR")));
    assert_eq!((v["counts"]["files_detected"].as_u64(), v["counts"]["files_test"].as_u64()), (Some(1), Some(1)));
    assert_eq!(v["counts"]["detections_by_provider"]["local"], 1);
}

#[test]
fn incomplete_files_stay_visible_beside_a_test_file() {
    let r = Root::new("eicar-inc", &[OTHER]);
    r.w("tree/a.com", &eicar());
    r.w("tree/big", &[b'a'; 4096]);
    let tree = r.p("tree");
    let (c, v) = r.json(&["scan", "--format", "json", "--max-body-size", "1024", tree.to_str().unwrap()]);
    assert_eq!((c, v["result"].as_str(), v["counts"]["files_incomplete"].as_u64()), (1, Some("TEST_FILE"), Some(1)));
    assert_eq!(v["summary"]["file_coverage"], "PARTIAL");
    let h = v["overview"]["headline"].as_str().unwrap();
    assert!(h.contains("TEST FILE - EICAR") && h.contains("Not every file was fully checked"), "{h}");
}

/// Text, history, comparison, HTML, statistics and metrics show the number of its own.
#[test]
fn every_output_counts_it_apart() {
    let r = Root::new("eicar-out", &[OTHER]);
    r.w("tree/plain.txt", b"plain");
    let tree = r.p("tree").to_str().unwrap().to_string();
    assert_eq!(r.scan().0, 0);
    r.w("tree/a.com", &eicar());
    let (c, text, _) = r.run(&["scan", "--format", "human", &tree]);
    assert_eq!(c, 1);
    assert!(text.contains("TEST FILE - EICAR : ") && text.contains("harmless") && text.contains("test files 1"), "{text}");
    assert!(!text.contains("DETECTED   :"), "{text}");
    // An unchanged test file is found again: it is never taken from the cache.
    let (c, v) = r.scan();
    assert_eq!((c, v["counts"]["files_test"].as_u64(), v["counts"]["files_cache_hit"].as_u64()), (1, Some(1), Some(1)));

    let (_, l) = r.json(&["report", "list", "--json"]);
    let seen: Vec<_> = l["scans"].as_array().unwrap().iter().map(|s| (s["result"].as_str().unwrap(), s["files_test"].as_i64())).collect();
    assert_eq!(seen, [("TEST_FILE", Some(1)), ("TEST_FILE", Some(1)), ("COMPLETE_NO_MATCH", Some(0))]);
    let first = l["scans"][1]["id"].as_str().unwrap().to_string();
    let (_, x) = r.json(&["report", "compare", &first, "--json"]);
    let ch = &x["comparison"]["changes"];
    assert_eq!((&ch["test_files"], ch["new"]["count"].as_u64()), (&serde_json::json!({ "previous": 0, "current": 1 }), Some(0)));
    let (_, t, _) = r.run(&["report", "compare", &first]);
    assert!(t.contains("Test files : 1 now, 0 before") && t.contains("TEST FILE - EICAR"), "{t}");
    let (_, t, _) = r.run(&["report", "detections"]);
    assert!(t.contains("TEST FILE - EICAR : ") && t.contains("Detected   : 0 files"), "{t}");
    let (_, page, _) = r.run(&["report", "html"]);
    assert!(page.contains("<h2>TEST FILE - EICAR (1)</h2>") && page.contains("<h2>Detected files (0)</h2>"), "{page}");
    let (_, s) = r.json(&["stats", "--json"]);
    let sr = &s["security_results"];
    assert_eq!((sr["test_file"].as_u64(), sr["clean"].as_u64(), sr["detected"].as_u64()), (Some(2), Some(1), Some(0)), "{sr}");
    let (_, m, _) = r.run(&["metrics", "show"]);
    for want in [
        "imvscan_scans_completed_total{result=\"test_file\"} 2",
        "imvscan_scans_completed_total{result=\"clean\"} 1",
        "imvscan_test_files_total 2",
        "imvscan_last_scan_test_files 1",
        "imvscan_files_detected_total 0",
        "imvscan_findings_total 0",
    ] {
        assert!(m.lines().any(|l| l == want), "{want}: {m}");
    }
    let (c, h) = r.json(&["report", "health", "--json"]);
    assert_eq!((c, h["security_status"].as_str()), (0, Some("none")), "{h}");
}

/// Other scanners must not report this program: the text is in one piece neither in the built program
/// nor in any source file.
#[test]
fn the_text_is_nowhere_in_one_piece() {
    // The first part alone is what many rules look for; the whole text contains it.
    let needle = String::from_utf8(eicar()[..40].to_vec()).unwrap();
    // The search of the standard library is fast also in a test build; the text is ASCII.
    let holds = |b: &[u8]| String::from_utf8_lossy(b).contains(&needle);
    assert!(holds(&[b"xxX5", &eicar()[..], b"x"].concat()), "the search works");
    assert!(!holds(&fs::read(env!("CARGO_BIN_EXE_imvscan")).unwrap()), "in the program");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut dirs: Vec<PathBuf> = ["src", "tests", "docs", "packaging", "fuzz", "scripts"].iter().map(|d| root.join(d)).collect();
    let mut read = 0;
    while let Some(d) = dirs.pop() {
        for x in fs::read_dir(&d).into_iter().flatten().flatten() {
            match x.file_type().unwrap() {
                t if t.is_dir() && x.file_name() != "target" => dirs.push(x.path()),
                t if t.is_file() => {
                    read += 1;
                    assert!(!holds(&fs::read(x.path()).unwrap()), "{}", x.path().display());
                }
                _ => {}
            }
        }
    }
    assert!(read > 100, "{read} files");
}
