// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Administrator report tests: file details, rule metadata, plain summary, grouping, comparison, HTML page
// Implements: ADR-044, ADR-043
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test implementation with synthetic fixtures
// =============================================================================
//! The report for a server administrator: what a detected file is, what the rule itself says
//! about it, the plain summary, grouping, the comparison with the previous scan and the HTML page.
//!
//! Portable mode, synthetic data only; markers are harmless text.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Value, json};

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const MARKER: &[u8] = b"IMVSCAN-OPERATOR-REPORT-MARKER";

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
    /// A file that the marker rule detects.
    fn bad(&self, rel: &str) -> PathBuf {
        self.w(rel, &[b"x ".as_slice(), MARKER].concat())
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
        (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str], want: i32) -> Value {
        let (c, o, e) = self.raw(args);
        assert_eq!(c, want, "{args:?}: {e}");
        serde_json::from_str(&o).unwrap_or_else(|x| panic!("{args:?}: {x}: {o}"))
    }
    fn text(&self, args: &[&str], want: i32) -> String {
        let (c, o, e) = self.raw(args);
        assert_eq!(c, want, "{args:?}: {e}");
        o
    }
    fn compile(&self) {
        let (c, _, e) = self.raw(&["signatures", "compile"]);
        assert_eq!(c, 0, "{e}");
    }
    fn setup(tag: &str) -> Self {
        let r = Root::new(tag);
        r.w("etc/imvscan/rules.d/local.ndb", format!("Test.Marker:0:*:{}\n", hex(MARKER)).as_bytes());
        r.compile();
        r
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn tool(name: &str, p: &std::path::Path) -> String {
    let o = Command::new(name).arg(p).output().unwrap();
    assert!(o.status.success(), "{name}");
    String::from_utf8(o.stdout).unwrap().split_whitespace().next().unwrap().to_string()
}

fn file<'a>(v: &'a Value, suffix: &str) -> &'a Value {
    let mut it = v["files"].as_array().unwrap().iter().filter(|f| f["path"].as_str().unwrap().ends_with(suffix));
    it.next().unwrap_or_else(|| panic!("no file {suffix}: {v:#}"))
}

// ---------------------------------------------------------------------------------------------
// Per file: owner, modification time, SHA-256; per rule: only what the rule declares
// ---------------------------------------------------------------------------------------------

#[test]
fn a_detected_file_has_owner_time_and_sha256_and_no_other_file_has() {
    let r = Root::setup("details");
    let bad = r.bad("tree/bad.php");
    fs::File::options().write(true).open(&bad).unwrap().set_modified(UNIX_EPOCH + Duration::from_millis(1_700_000_000_123)).unwrap();
    r.w("tree/clean.txt", b"clean");
    let md = fs::metadata(&bad).unwrap();
    let passwd = fs::read_to_string("/etc/passwd").unwrap();
    let name = passwd.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f.get(2) == Some(&md.uid().to_string().as_str()));
    let want = json!({
        "owner": { "uid": md.uid(), "gid": md.gid(), "user": name.map(|f| f[0].to_string()) },
        "modified_at": "2023-11-14T22:13:20.123Z",
        "sha256": tool("sha256sum", &bad),
    });
    let facts = |f: &Value| json!({ "owner": f["owner"], "modified_at": f["modified_at"], "sha256": f["sha256"] });

    // Fresh, then from the cache (file not read), then persisted: the same facts.
    let v = r.json(&["scan", "--all", &r.s("tree")], 1);
    assert_eq!(facts(file(&v, "bad.php")), want);
    let v2 = r.json(&["scan", "--all", &r.s("tree")], 1);
    assert_eq!(file(&v2, "bad.php")["cache"], "hit", "{v2:#}");
    assert_eq!(facts(file(&v2, "bad.php")), want, "cached");
    let d = r.json(&["report", "detections", "--json"], 0);
    assert_eq!(facts(file(&d, "bad.php")), want, "report detections");
    assert_eq!(file(&d, "bad.php")["size"], md.len());

    // A file without a finding never gets a digest, owner or time in the report.
    let clean = file(&v, "clean.txt").as_object().unwrap();
    assert!(!["owner", "modified_at", "sha256"].iter().any(|k| clean.contains_key(*k)), "{clean:?}");
    let digest = tool("sha256sum", &r.p("tree/clean.txt"));
    assert!(!v.to_string().contains(&digest) && !v2.to_string().contains(&digest));
}

#[test]
fn a_sha256_that_was_not_computed_is_null() {
    let r = Root::new("nosha");
    let big = r.w("tree/big.bin", &vec![b'x'; 4096]);
    r.w("etc/imvscan/rules.d/local.hdb", format!("{}:4096:Test.Big\n", tool("md5sum", &big)).as_bytes());
    r.compile();
    // Over the body limit: read only for the MD5 rule.
    let v = r.json(&["scan", "--max-body-size", "1024", &r.s("tree")], 1);
    let f = file(&v, "big.bin");
    assert_eq!((f["sha256"].clone(), f["coverage"].clone()), (Value::Null, json!("PARTIAL")), "{f:#}");
    assert!(f.as_object().unwrap().contains_key("sha256") && f["owner"]["uid"].is_u64(), "{f:#}");
}

#[test]
fn severity_confidence_and_score_come_from_the_rule_or_are_absent() {
    let r = Root::new("meta");
    r.w("etc/imvscan/rules.d/local.ndb", format!("Test.Marker:0:*:{}\n", hex(MARKER)).as_bytes());
    let rule =
        |name: &str, meta: &str| format!("rule {name} {{ {meta} strings: $a = \"{}\" condition: $a }}\n", String::from_utf8_lossy(MARKER));
    let long = "z".repeat(500);
    let rules = [
        rule("Declares", "meta: author = \"A. Tester\" Severity = \"high\" score = 75 confidence = \"low\" date = \"2026-01-01\""),
        rule("Silent", "meta: author = \"A. Tester\""),
        rule("Twice", "meta: score = 10 score = 90 severity = \"\""),
        rule("Long", &format!("meta: severity = \"{long}\"")),
    ];
    r.w("etc/imvscan/rules.d/local.yar", rules.concat().as_bytes());
    r.compile();
    r.bad("tree/bad.php");
    // The second scan answers from the cache.
    for run in ["fresh", "cached"] {
        let v = r.json(&["scan", &r.s("tree")], 1);
        let meta = |name: &str| -> Value {
            let f = file(&v, "bad.php")["findings"].as_array().unwrap().iter().find(|x| x["rule_name"] == name).unwrap();
            f.get("rule_metadata").cloned().unwrap_or(json!("absent"))
        };
        assert_eq!(meta("Declares"), json!({ "confidence": "low", "score": "75", "severity": "high" }), "{run}");
        assert_eq!(meta("Silent"), "absent", "{run}");
        assert_eq!(meta("Test.Marker"), "absent", "{run}: a format without such metadata");
        assert_eq!(meta("Twice"), json!({ "score": "10" }), "{run}: first value, empty value ignored");
        assert_eq!(meta("Long"), json!({ "severity": "z".repeat(100) }), "{run}: bounded");
    }
}

// ---------------------------------------------------------------------------------------------
// Plain summary first, one block per file, bounded text
// ---------------------------------------------------------------------------------------------

#[test]
fn the_human_report_ends_with_a_plain_summary_and_shows_each_file_once() {
    let r = Root::setup("plain");
    r.w("etc/imvscan/rules.d/second.ndb", format!("Test.Second:0:*:{}\n", hex(b"OPERATOR-REPORT")).as_bytes());
    r.compile();
    let bad = r.bad("tree/bad.php");
    r.w("tree/big.bin", &vec![b'x'; 4096]);
    r.w("tree/doc.gz", b"\x1f\x8b\x08\x00compressed");
    symlink("bad.php", r.p("tree/link")).unwrap();
    let args = ["scan", "--format", "human", "--max-body-size", "1024", &r.s("tree")];
    let out = r.text(&args, 1);
    let at = |s: &str| out.find(s).unwrap_or_else(|| panic!("no {s:?} in:\n{out}"));
    assert!(at("\nDETAILS\n") < at("\nDETECTED   : ") && at("\nDETECTED   : ") < at("\nSUMMARY\n"), "{out}");
    let plain = &out[at("\nDETECTED   : ")..];
    assert!(
        at("\n  Saved as        : SCAN-") < at("\n  Result          : ") && at("\n  Result          : ") < at("\n  Next step       : "),
        "{out}"
    );
    for want in [
        format!("  Scanned         : {}\n  Files           : 3 files found: 2 checked, 1 not fully checked\n", r.s("tree")),
        "  Result          : Rules matched in 1 file.  [DETECTED, exit 1]\n".into(),
        "  Needs attention : 1 file detected (2 rule matches)\n                  : 1 file not fully checked\n".into(),
        format!("  Not checked     : 1 file larger than the size limit: the content rules were not applied: {}\n", r.s("tree/big.bin")),
        "                  : 1 symbolic link not followed\n".into(),
        "                  : 1 archive, compressed file, document or font: what is packed inside was not checked\n".into(),
        "  Next step       : Review each detected file.".into(),
        format!("  SHA-256  : {}\n", tool("sha256sum", &bad)),
        "  Rule     : local.ndb:1:Test.Marker  [local pattern]\n".into(),
        "  Rule     : second.ndb:1:Test.Second  [local pattern]\n".into(),
    ] {
        assert!(plain.contains(&want), "{want:?} missing in:\n{plain}");
    }
    assert_eq!(out.matches("DETECTED   : ").count(), 1, "two rules, one file, one block:\n{out}");
    assert!(!plain.contains("CLEAN"), "{plain}");

    // The same facts in JSON, and from the persisted report.
    let v = r.json(&["scan", "--max-body-size", "1024", &r.s("tree")], 1);
    let codes = |v: &Value, k: &str| -> Vec<String> {
        v["overview"][k].as_array().unwrap().iter().map(|n| n["code"].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(codes(&v, "attention"), ["files_detected", "files_incomplete"]);
    assert_eq!(codes(&v, "not_checked"), ["size_limit", "symlink", "container_not_unpacked"]);
    assert_eq!(codes(&v, "next_steps"), ["review_files", "raise_size_limit"]);
    let text = v["overview"]["next_steps"][1]["text"].as_str().unwrap_or_default();
    assert!(text.contains("scan.max_body_size") && text.contains(&format!("{} is 64 MiB", 64 << 20)), "{text}");
    let latest = r.json(&["report", "latest", "--json"], 0);
    assert_eq!((&latest["overview"], &latest["detection_groups"]), (&v["overview"], &v["detection_groups"]));
    let text = r.text(&["report", "latest"], 0);
    assert!(text.contains("\nSUMMARY\n") && text.contains("1 file larger than the size limit"), "{text}");
}

/// What no rule can see is said: a PDF is counted as not unpacked, and for a phar, which is not recognised, there is one line in every
/// report. No output promises more than was done.
#[test]
fn no_output_says_that_everything_inside_a_file_was_checked() {
    let r = Root::setup("stored");
    r.w("tree/packed.pdf", b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\nx\x9c+.)\xca\xccK\x07\x00\nendstream\n%%EOF\n");
    let line = "compressed or encoded parts that iMVScan does not recognise, for example in PHP archives (phar) and RTF files: not looked into, not counted";
    r.w("tree/packed.phar", b"<?php __HALT_COMPILER(); ?>\r\npacked");
    let packed = "1 archive, compressed file, document or font: what is packed inside was not checked";
    let human = r.text(&["scan", "--format", "human", &r.s("tree")], 0);
    assert!(human.contains(&format!("\n  Not checked     : {packed}\n                  : {line}\n")), "{human}");
    let v = r.json(&["scan", &r.s("tree")], 0);
    assert_eq!((&v["result"], &v["counts"]["files_incomplete"]), (&json!("COMPLETE_NO_MATCH"), &json!(0)));
    let codes: Vec<_> = v["overview"]["not_checked"].as_array().unwrap().iter().map(|n| n["code"].as_str().unwrap()).collect();
    assert_eq!(codes, ["container_not_unpacked"], "what is true for every scan is no finding of this one");
    assert_eq!(v["detection_coverage"]["containers_by_format"], json!({ "pdf": 1 }));
    let latest = r.text(&["report", "latest"], 0);
    let page = r.text(&["report", "html"], 0);
    assert!(latest.contains(line) && page.contains(line), "{latest}\n{page}");
    // With something left out, the line comes last.
    symlink("packed.pdf", r.p("tree/link")).unwrap();
    let more = r.text(&["scan", "--format", "human", &r.s("tree")], 0);
    assert!(
        more.contains(&format!(
            "  Not checked     : 1 symbolic link not followed\n                  : {packed}\n                  : {line}\n"
        )),
        "{more}"
    );
    for out in [&human, &latest, &page, &more, &v.to_string()] {
        for promise in [
            "nothing was left out",
            "every file with all rules",
            "fully inspected",
            "fully scanned",
            " fully checked,",
            "complete coverage,",
        ] {
            assert!(!out.contains(promise), "{promise:?} in:\n{out}");
        }
    }
}

#[test]
fn a_report_of_the_previous_schema_is_still_readable_and_nothing_is_invented() {
    let r = Root::setup("old");
    r.bad("tree/bad.php");
    let v = r.json(&["scan", &r.s("tree")], 1);
    let f = r.p(&format!("var/lib/imvscan/reports/{}.json", v["scan_id"].as_str().unwrap()));
    let mut old = v.clone();
    old["schema_version"] = json!("0.5");
    for k in ["overview", "detection_groups"] {
        old.as_object_mut().unwrap().remove(k).unwrap();
    }
    for k in ["owner", "modified_at", "sha256"] {
        old["files"][0].as_object_mut().unwrap().remove(k).unwrap();
    }
    fs::write(&f, old.to_string()).unwrap();
    let latest = r.json(&["report", "latest", "--json"], 0);
    assert_eq!((&latest["overview"], &latest["detection_groups"]), (&v["overview"], &v["detection_groups"]), "derived on reading");
    let d = r.json(&["report", "detections", "--json"], 0);
    assert_eq!((d["files"][0]["owner"].clone(), d["files"][0]["sha256"].clone()), (Value::Null, Value::Null));
    let t = r.text(&["report", "detections"], 0);
    assert!(t.contains("owner not recorded, modified not recorded") && t.contains("SHA-256  : not computed"), "{t}");
}

#[test]
fn many_detections_are_grouped_and_the_text_says_what_it_left_out() {
    let r = Root::setup("many");
    for i in 0..60 {
        r.bad(&format!("tree/home/a/public_html/up/f{i:02}.php"));
    }
    for i in 0..30 {
        r.bad(&format!("tree/data/d{i:02}/x.bin"));
    }
    let blocks = |s: &str| s.lines().filter(|l| l.starts_with("DETECTED   : ")).count();
    let human = r.text(&["scan", "--format", "human", &r.s("tree")], 1);
    assert_eq!(blocks(&human), 50, "{human}");
    assert!(human.contains("NOT SHOWN  : 40 more detected files; the JSON report (--format json) lists every file\n"), "{human}");
    assert!(human.contains("BY SITE OR DIRECTORY (31)\n"), "{human}");
    assert!(human.contains(&format!("      60 files  {}  (site)\n", r.s("tree/home/a/public_html"))), "{human}");
    assert!(human.contains("  Not shown: 11 more sites or directories with 11 files\n"), "{human}");

    // JSON is complete.
    let d = r.json(&["report", "detections", "--json"], 0);
    assert_eq!(d["files"].as_array().unwrap().len(), 90);
    let g = &d["detection_groups"];
    assert_eq!((g["total"].clone(), g["groups_omitted"].clone(), g["files_omitted"].clone()), (json!(31), json!(0), json!(0)));
    assert_eq!(g["groups"][0]["files"], 60);

    let t = r.text(&["report", "detections"], 0);
    assert!(blocks(&t) == 50 && t.contains("NOT SHOWN  : 40 more detected files; use --limit 0"), "{t}");
    let t = r.text(&["report", "detections", "--limit", "0"], 0);
    assert!(blocks(&t) == 90 && !t.contains("NOT SHOWN"), "{t}");
    assert_eq!(blocks(&r.text(&["report", "detections", "--limit", "3"], 0)), 3);
}
// ---------------------------------------------------------------------------------------------
// Comparison with the previous report of the same roots
// ---------------------------------------------------------------------------------------------

/// The four lists of a comparison, as path suffixes below `tree/`.
fn lists(r: &Root, v: &Value) -> [Vec<String>; 4] {
    let base = r.s("tree/");
    ["new", "still_present", "gone", "not_verified"].map(|k| {
        let l = &v["comparison"]["changes"][k];
        let files: Vec<String> = l["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap().replace(&base, "")).collect();
        assert_eq!(l["count"], files.len(), "{k}: {l}");
        files
    })
}

#[test]
fn the_comparison_lists_new_present_and_gone_files() {
    let r = Root::setup("compare");
    for f in ["a.php", "b.php", "c.php"] {
        r.bad(&format!("tree/{f}"));
    }
    let tree = r.s("tree");
    r.json(&["scan", &tree], 1);
    let first = r.json(&["report", "compare", "--json"], 0);
    assert_eq!((first["comparison"]["baseline"].clone(), first["comparison"]["changes"].clone()), (json!("NO_BASELINE"), Value::Null));
    assert!(r.text(&["report", "latest"], 0).contains("  Compared        : no earlier scan of the same paths"));

    // One removed, one cleaned, one changed but still bad, one new.
    fs::remove_file(r.p("tree/a.php")).unwrap();
    r.w("tree/b.php", b"clean now");
    r.w("tree/c.php", &[b"changed ".as_slice(), MARKER].concat());
    r.bad("tree/d.php");
    r.json(&["scan", &tree], 1);
    let v = r.json(&["report", "compare", "--json"], 0);
    let s = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(lists(&r, &v), [s(&["d.php"]), s(&["c.php"]), s(&["a.php", "b.php"]), s(&[])], "{v:#}");
    let ch = &v["comparison"]["changes"];
    assert_eq!((ch["signatures_changed"].clone(), ch["new"]["files"][0]["previously_checked"].clone()), (json!(false), json!(true)));
    assert_eq!(ch["still_present"]["files"][0]["content_changed"], true);
    let t = r.text(&["report", "compare"], 0);
    assert!(t.contains("1 new, 1 still present, 2 gone since "), "{t}");
    assert!(t.contains("GONE (2)\n") && t.contains("c.php  (content changed)\n") && !t.contains("NOT VERIFIED"), "{t}");
    assert_eq!(r.json(&["report", "latest", "--json"], 0)["comparison"], v["comparison"]);

    // Other roots or another policy are never compared.
    r.json(&["scan", "--max-body-size", "4096", &tree], 1);
    assert_eq!(r.json(&["report", "compare", "--json"], 0)["comparison"]["baseline"], "NO_BASELINE");
    r.json(&["scan", &r.s("tree/d.php")], 1);
    assert_eq!(r.json(&["report", "compare", "--json"], 0)["comparison"]["baseline"], "NO_BASELINE");

    // New signatures: said, because a file can then be new without having changed.
    r.w("etc/imvscan/rules.d/second.ndb", format!("Test.Clean:0:*:{}\n", hex(b"clean now")).as_bytes());
    r.compile();
    r.json(&["scan", &tree], 1);
    let v = r.json(&["report", "compare", "--json"], 0);
    assert_eq!(lists(&r, &v)[0], ["b.php"], "{v:#}");
    assert_eq!(v["comparison"]["changes"]["signatures_changed"], true);
    assert!(r.text(&["report", "compare"], 0).contains("Note       : The signatures changed"));

    // The report of the previous scan was removed: nothing is compared, nothing is claimed.
    r.json(&["scan", &tree], 1);
    let prev = r.json(&["report", "compare", "--json"], 0)["comparison"]["previous_scan_id"].as_str().unwrap().to_string();
    fs::remove_file(r.p(&format!("var/lib/imvscan/reports/{prev}.json"))).unwrap();
    let v = r.json(&["report", "compare", "--json"], 0);
    assert_eq!(v["comparison"]["baseline"], "PREVIOUS_REPORT_UNAVAILABLE");
    assert_eq!((v["comparison"]["previous_scan_id"].clone(), v["comparison"]["changes"].clone()), (json!(prev), Value::Null));
}

/// (counts of new, present, gone, not verified; reason per file not verified)
fn verdicts(r: &Root) -> ([u64; 4], Vec<(String, String)>) {
    let v = r.json(&["report", "compare", "--json"], 0);
    let c = &v["comparison"]["changes"];
    let reason = |f: &Value| (f["path"].as_str().unwrap().replace(&r.s("tree/"), ""), f["reason"].as_str().unwrap_or("?").to_string());
    (
        ["new", "still_present", "gone", "not_verified"].map(|k| c[k]["count"].as_u64().unwrap()),
        c["not_verified"]["files"].as_array().unwrap().iter().map(reason).collect(),
    )
}

/// The report lists 100 excluded paths and 100 archives; a site has more. What is behind the
/// 101st must not be called gone, and a removed file must still be.
#[test]
fn more_exclusions_than_the_report_lists_hide_nothing() {
    let r = Root::setup("cut");
    r.bad("tree/site/evil.php");
    r.bad("tree/zz.php");
    r.bad("tree/gone.php");
    for i in 0..120 {
        symlink("/nonexistent", r.p(&format!("tree/a{i:03}"))).unwrap();
        r.w(&format!("tree/b{i:03}.gz"), b"\x1f\x8b\x08\x00");
    }
    let tree = r.s("tree");
    r.json(&["scan", "--format", "json", &tree], 1);
    fs::rename(r.p("tree/site"), r.p("elsewhere")).unwrap();
    symlink(r.p("elsewhere"), r.p("tree/site")).unwrap();
    // Recognised as an archive now (tar magic), its rule text gone.
    r.w("tree/zz.php", &[&[b' '; 257][..], b"ustar", &[b' '; 300]].concat());
    fs::remove_file(r.p("tree/gone.php")).unwrap();
    r.json(&["scan", "--format", "json", &tree], 0);
    let want = [("site/evil.php", "not_checked"), ("zz.php", "container_not_unpacked")].map(|(a, b)| (a.to_string(), b.to_string()));
    assert_eq!(verdicts(&r), ([0, 0, 1, 2], want.to_vec()));
    let t = r.text(&["report", "compare"], 0);
    assert!(t.contains("GONE (1)") && t.contains("zz.php  (an archive now; what is inside was not checked)"), "{t}");
}

#[test]
fn paths_that_differ_only_in_undecodable_bytes_are_two_files() {
    use std::os::unix::ffi::OsStrExt;
    let r = Root::setup("lossy");
    let path = |b: &[u8]| r.p("tree").join(std::ffi::OsStr::from_bytes(b));
    fs::create_dir_all(r.p("tree")).unwrap();
    for n in [&b"a\xff"[..], b"a\xfe"] {
        fs::write(path(n), MARKER).unwrap();
    }
    let tree = r.s("tree");
    let v = r.json(&["scan", "--format", "json", &tree], 1);
    assert_eq!(v["files"].as_array().unwrap().iter().filter(|f| f["path_hex"].is_string()).count(), 2, "{v:#}");
    fs::remove_file(path(b"a\xff")).unwrap();
    r.json(&["scan", "--format", "json", &tree], 1);
    assert_eq!(verdicts(&r).0, [0, 1, 1, 0]);
    let v = r.json(&["report", "compare", "--json"], 0);
    let hex = |k: &str| v["comparison"]["changes"][k]["files"][0]["path_hex"].as_str().unwrap().to_string();
    assert!(hex("gone").ends_with("61ff") && hex("still_present").ends_with("61fe"), "{v:#}");
}

/// A report that another program version wrote: said in the text, the page and the JSON report.
#[test]
fn a_new_program_version_is_named_as_a_cause_of_new_detections() {
    let r = Root::setup("engine");
    r.bad("tree/a.php");
    let tree = r.s("tree");
    r.json(&["scan", "--format", "json", &tree], 1);
    let id = r.json(&["report", "latest", "--json"], 0)["scan_id"].as_str().unwrap().to_string();
    let path = r.p(&format!("var/lib/imvscan/reports/{id}.json"));
    let mut old: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    old["build"]["engine_version"] = json!("0.1.0");
    fs::write(&path, old.to_string()).unwrap();
    r.json(&["scan", "--format", "json", &tree], 1);
    let v = r.json(&["report", "compare", "--json"], 0);
    assert_eq!(v["comparison"]["changes"]["engine_version_changed"], true, "{v:#}");
    for page in [r.text(&["report", "compare"], 0), r.text(&["report", "html"], 0)] {
        assert!(page.contains("new detections may come from the new program version"), "{page}");
    }
}

#[test]
fn a_file_that_was_not_checked_is_never_reported_as_gone() {
    let r = Root::setup("unverified");
    for f in ["big.php", "dir/x.php", "moved/y.php", "gone.php"] {
        r.bad(&format!("tree/{f}"));
    }
    let args = ["scan", "--max-body-size", "1024", &r.s("tree")];
    r.json(&args, 1);
    // Too large now; below a directory that is now a symbolic link; really removed.
    r.w("tree/big.php", &[vec![b'x'; 4096], MARKER.to_vec()].concat());
    fs::rename(r.p("tree/moved"), r.p("elsewhere")).unwrap();
    symlink(r.p("elsewhere"), r.p("tree/moved")).unwrap();
    fs::remove_file(r.p("tree/gone.php")).unwrap();
    // Unreadable directory (no effect for root, which reads it anyway).
    fs::set_permissions(r.p("tree/dir"), fs::Permissions::from_mode(0o000)).unwrap();
    let root = fs::read_dir(r.p("tree/dir")).is_ok();
    r.json(&args, if root { 1 } else { 2 });
    fs::set_permissions(r.p("tree/dir"), fs::Permissions::from_mode(0o755)).unwrap();
    let v = r.json(&["report", "compare", "--json"], 0);
    let [new, present, gone, not_verified] = lists(&r, &v);
    assert_eq!((new.len(), gone), (0, vec!["gone.php".to_string()]), "{v:#}");
    let mut want = vec!["big.php", "dir/x.php", "moved/y.php"];
    if root {
        want.remove(1);
        assert_eq!(present, ["dir/x.php"]);
    }
    assert_eq!(not_verified, want, "{v:#}");
    let t = r.text(&["report", "compare"], 0);
    assert!(t.contains("NOT VERIFIED") && t.contains("was not checked this time"), "{t}");

    // Checked again: they are present, and marked as not checked before.
    r.json(&["scan", "--max-body-size", "1024", &r.s("tree")], 1);
    let v = r.json(&["report", "compare", "--json"], 0);
    if !root {
        assert_eq!(lists(&r, &v)[0], ["dir/x.php"], "{v:#}");
        assert_eq!(v["comparison"]["changes"]["new"]["files"][0]["previously_checked"], false);
    }
}
// ---------------------------------------------------------------------------------------------
// HTML page: self-contained, static, every value escaped
// ---------------------------------------------------------------------------------------------

/// A wrong path is named, not counted as "1 file not fully checked". Nothing to scan at all: exit 3 before
/// the scan, no report and no record.
#[test]
fn a_path_that_does_not_exist_is_named() {
    let r = Root::setup("nopath");
    let codes = |v: &Value, k: &str| -> Vec<String> {
        v["overview"][k].as_array().unwrap().iter().map(|x| x["code"].as_str().unwrap().to_string()).collect()
    };
    r.w("tree/ok.txt", b"plain");
    symlink("nowhere", r.p("dangling")).unwrap();
    let (tree, gone) = (r.s("tree"), r.s("no-such-dir"));
    // None exists.
    for given in [vec![gone.clone()], vec![r.s("dangling")], vec![gone.clone(), r.s("tree/ok.txt/below")]] {
        let mut a = vec!["scan"];
        a.extend(given.iter().map(String::as_str));
        let (c, o, e) = r.raw(&a);
        let start = if given.len() == 1 { "imvscan: this path does not exist: " } else { "imvscan: these paths do not exist: " };
        // Behind it only how the program was started.
        let e = e.split("\n\nIn these commands ").next().unwrap().trim_end();
        assert_eq!((c, o.as_str(), e), (3, "", format!("{start}{}", given.join(", ")).as_str()));
    }
    let (c, _, e) = r.raw(&["report", "list", "--json"]);
    assert!(c == 3 && e.contains("There is no scan yet"), "a refused scan left a record: {e}");

    // One of two: the scan runs, is incomplete, and names the path everywhere.
    let v = r.json(&["scan", &tree, &gone], 2);
    let named = format!("does not exist: {gone}");
    assert_eq!(
        (&v["result"], &v["missing_paths"], &v["counts"]["files_scanned"]),
        (&"INCOMPLETE".into(), &serde_json::json!([gone]), &1.into())
    );
    let o = &v["overview"];
    assert!(o["headline"].as_str().unwrap().contains(&named), "{o:#}");
    assert_eq!(codes(&v, "attention"), ["path_missing"], "not one more incomplete file: {o:#}");
    assert!(o["statements"].to_string().contains("Detection coverage: incomplete (1 given path missing"), "{o:#}");
    assert_eq!(codes(&v, "not_checked"), ["path_missing"], "{o:#}");
    assert_eq!(codes(&v, "next_steps"), ["correct_paths"], "{o:#}");
    let (c, text, e) = r.raw(&["scan", "--format", "human", &tree, &gone]);
    assert!(c == 2 && text.contains(&named) && e.contains(&named) && !text.contains("1 file not fully checked"), "{text} {e}");
    assert!(r.text(&["report", "latest"], 0).contains(&named));
    assert!(r.text(&["report", "html"], 0).contains(&named));
    // A detection keeps exit 1 and does not hide the wrong path.
    r.bad("tree/bad.php");
    let v = r.json(&["scan", &tree, &gone], 1);
    assert_eq!((&v["result"], codes(&v, "attention")), (&"DETECTED".into(), vec!["files_detected".to_string(), "path_missing".into()]));

    // The paths of the configuration, as doctor sees them.
    let roots = |r: &Root| {
        let (c, o, _) = r.raw(&["doctor", "--json"]);
        let v: Value = serde_json::from_str(&o).unwrap();
        let ck = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "scan_roots").unwrap().clone();
        (c, ck["level"].as_str().unwrap().to_string(), ck["detail"].as_str().unwrap().contains(&named))
    };
    r.w("etc/imvscan/imvscan.toml", format!("[scan]\nroots = [\"{tree}\", \"{gone}\"]\n").as_bytes());
    assert_eq!(roots(&r), (0, "warn".into(), true));
    r.w("etc/imvscan/imvscan.toml", format!("[scan]\nroots = [\"{gone}\"]\n").as_bytes());
    assert_eq!(roots(&r), (3, "fail".into(), true));
    assert_eq!(r.raw(&["scan"]).0, 3);
}

/// `report html --output` and `scan --output`: private file, an existing one replaced without new rights, and
/// nothing else than a regular file is touched.
#[test]
fn a_report_file_is_private_and_replaces_nothing_but_a_file() {
    let r = Root::setup("outfile");
    let bad = r.bad("tree/bad.php");
    r.json(&["scan", &r.s("tree")], 1);
    let mode = |rel: &str| fs::symlink_metadata(r.p(rel)).unwrap().permissions().mode() & 0o7777;
    let html = |rel: &str| r.raw(&["report", "html", "--output", &r.s(rel)]);
    fs::create_dir_all(r.p("out")).unwrap();
    // New: no right for others, whatever the umask of the test is.
    assert_eq!(html("out/new.html").0, 0);
    assert_eq!(mode("out/new.html") & !0o640, 0, "{:o}", mode("out/new.html"));
    assert!(fs::read_to_string(r.p("out/new.html")).unwrap().ends_with("</html>\n"));
    // Existing: replaced; a wider mode is narrowed, a narrower one stays.
    for (old, max) in [(0o666, 0o640), (0o600, 0o600), (0o400, 0o400)] {
        r.w("out/old.html", b"old");
        fs::set_permissions(r.p("out/old.html"), fs::Permissions::from_mode(old)).unwrap();
        let (c, _, e) = html("out/old.html");
        assert_eq!((c, mode("out/old.html") & !max), (0, 0), "{old:o}: {e}");
        assert!(fs::read_to_string(r.p("out/old.html")).unwrap().starts_with("<!DOCTYPE html>"));
        fs::remove_file(r.p("out/old.html")).unwrap();
    }
    // A link, also a dangling one, a directory and a device-like object are refused and stay as they are. The scan
    // is refused before it starts.
    r.w("out/target", b"mine");
    symlink("target", r.p("out/link")).unwrap();
    symlink("nowhere", r.p("out/dangling")).unwrap();
    fs::create_dir(r.p("out/dir")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(r.p("out/socket")).unwrap();
    let ino = |rel: &str| fs::symlink_metadata(r.p(rel)).unwrap().ino();
    let scans = || r.json(&["report", "list", "--json"], 0)["scans"].as_array().unwrap().len();
    let n = scans();
    for name in ["out/link", "out/dangling", "out/dir", "out/socket"] {
        let i = ino(name);
        for args in [vec!["report", "html", "--output"], vec!["scan", bad.to_str().unwrap(), "--output"]] {
            let to = r.s(name);
            let (c, o, e) = r.raw(&[&args[..], &[to.as_str()]].concat());
            assert_eq!((c, o.as_str()), (3, ""), "{name}: {e}");
            assert!(e.contains("it was not changed"), "{e}");
        }
        assert_eq!(ino(name), i, "{name} was replaced");
    }
    assert_eq!(scans(), n, "a refused scan was recorded");
    assert_eq!(fs::read(r.p("out/target")).unwrap(), b"mine");
    let mut left: Vec<_> = fs::read_dir(r.p("out")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    left.sort();
    assert_eq!(left, ["dangling", "dir", "link", "new.html", "socket", "target"], "temporary files left");
}

#[test]
fn the_html_page_is_static_self_contained_and_escapes_every_value() {
    let r = Root::new("html");
    let rule = "Evil<script>alert(1)</script>\"'&";
    r.w("etc/imvscan/rules.d/local.ndb", format!("{rule}:0:*:{}\n", hex(MARKER)).as_bytes());
    let yara = "rule Y { meta: author = \"<img src=x onerror=alert(2)>\" severity = \"<b>high</b>\" strings: $a = \"IMVSCAN-OPERATOR\" condition: $a }";
    r.w("etc/imvscan/rules.d/local.yar", yara.as_bytes());
    r.compile();
    for f in ["<script src='http:x'>", "\"onload=\"x", "a&b", "bidi\u{202e}x", "nl\n<h1>x"] {
        r.bad(&format!("tree/<i>dir/{f}.php"));
    }
    r.bad("tree/other/x.php");
    r.json(&["scan", &r.s("tree")], 1);
    r.json(&["scan", &r.s("tree")], 1);
    let page = r.text(&["report", "html"], 0);

    // Only the page's own tags, none with an attribute except those of the fixed head.
    let known = [
        "!DOCTYPE html",
        "html lang=\"en\"",
        "/html",
        "head",
        "/head",
        "meta charset=\"utf-8\"",
        "meta name=\"referrer\" content=\"no-referrer\"",
        "title",
        "/title",
        "style",
        "/style",
        "body",
        "/body",
        "h1",
        "/h1",
        "h2",
        "/h2",
        "h3",
        "/h3",
        "table",
        "/table",
        "tr",
        "/tr",
        "th",
        "/th",
        "td",
        "/td",
        "ul",
        "/ul",
        "li",
        "/li",
        "code",
        "/code",
        "p",
        "/p",
    ];
    for tag in page.split('<').skip(1).map(|t| t.split('>').next().unwrap()) {
        assert!(
            known.contains(&tag) || tag.starts_with("meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "),
            "tag <{tag}>"
        );
    }
    assert!(!page.contains("url(") && !page.contains("@import") && !page.contains('\u{202e}'), "{page}");
    for want in [
        "Evil&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;",
        "rule author: &lt;img src=x onerror=alert(2)&gt;",
        "severity &lt;b&gt;high&lt;/b&gt; (as declared by the rule)",
        "/&lt;i&gt;dir/a&amp;b.php",
        "bidi\\u{202e}x.php",
        "nl\\x0a&lt;h1&gt;x.php",
        "0 new, 6 still present, 0 gone",
        &tool("sha256sum", &r.p("tree/other/x.php")),
    ] {
        assert!(page.contains(want), "{want:?} missing in:\n{page}");
    }
    assert_eq!(page.matches("<h3>").count(), 6, "one section per file");

    // To a file: the same page, not readable by others.
    let out = r.s("page.html");
    assert_eq!(r.text(&["report", "html", "--output", &out], 0), "");
    assert_eq!(fs::read_to_string(&out).unwrap(), page);
    assert_eq!(fs::metadata(&out).unwrap().mode() & 0o027, 0, "no access for others, no write for the group");
    let (c, _, e) = r.raw(&["report", "html", "--output", &r.s("missing/page.html")]);
    assert!(c == 4 && e.contains("cannot write report"), "{c} {e}");
}

/// Without `--format`: text on a terminal, JSON everywhere else. A named format always wins, and
/// the exit code never depends on it.
#[test]
fn the_default_format_depends_only_on_a_terminal() {
    let r = Root::setup("format");
    r.w("tree/marked.txt", MARKER);
    let tree = r.0.join("tree");
    let (bin, root, tree) = (env!("CARGO_BIN_EXE_imvscan"), r.0.to_str().unwrap(), tree.to_str().unwrap());
    let out = r.0.join("out");
    let is_json = |s: &str| serde_json::from_str::<Value>(s).is_ok_and(|v| v["schema_version"].is_string());
    let is_human = |s: &str| s.contains("Needs attention") && !is_json(s);
    let sh = |tail: &str, extra: &str| {
        let line = format!("'{bin}' --root '{root}' scan {extra} '{tree}' {tail}");
        let o = Command::new("sh").args(["-c", &line]).output().unwrap();
        (o.status.code(), String::from_utf8(o.stdout).unwrap())
    };
    // `script` (util-linux, on every supported system) gives the command a pseudo-terminal.
    let pty = |extra: &str| {
        let line = format!("'{bin}' --root '{root}' scan {extra} '{tree}' 2>/dev/null");
        let o = Command::new("script")
            .args(["-qec", &line, "/dev/null"])
            .env("SHELL", "/bin/sh")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("this test needs script(1)");
        (o.status.code(), String::from_utf8(o.stdout).unwrap().replace("\r\n", "\n"))
    };
    for (extra, terminal_human, other_human) in [("", true, false), ("--format json", false, false), ("--format human", true, true)] {
        let want = |human: bool, (code, s): (Option<i32>, String), what: &str| {
            assert_eq!(code, Some(1), "{what} {extra}: {s}");
            assert!(if human { is_human(&s) } else { is_json(&s) }, "{what} {extra}: {s}");
        };
        want(other_human, sh("", extra), "pipe");
        let (code, printed) = sh(&format!("> '{}'", out.display()), extra);
        assert_eq!(printed, "");
        want(other_human, (code, fs::read_to_string(&out).unwrap()), "file");
        want(terminal_human, pty(extra), "terminal");
        // --output: the content of the file is the same with and without a terminal.
        for terminal in [false, true] {
            let _ = fs::remove_file(&out);
            let e = format!("{extra} --output '{}'", out.display());
            let (code, printed) = if terminal { pty(&e) } else { sh("", &e) };
            assert_eq!(printed.trim(), "", "nothing on stdout with --output");
            want(other_human, (code, fs::read_to_string(&out).unwrap()), "--output");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// What a limit leaves out is still attributed: every provider and every rule author
// ---------------------------------------------------------------------------------------------

/// `n` body rules for the marker, then YARA rules of the provider synth-b and of two authors.
fn many_aliases(tag: &str, n: usize) -> Root {
    let r = Root::new(tag);
    let def = "[provider]\nid = \"synth-b\"\nname = \"Synthetic\"\ncategory = \"community\"\nlicense_model = \"free\"\n[acquisition]\nmethod = \"local-import\"\n\
               [compatibility]\nformats = [\"yara\"]\n[policy]\nauthorization_required = false\nredistribution = false\nallow_local_compilation = true\n\
               [retention]\nexpiry_policy = \"none\"\n";
    r.w("usr/share/imvscan/feeds/synth-b.toml", def.as_bytes());
    r.w("etc/imvscan/feeds.d/synth-b.toml", b"[feed]\nenabled = true\n");
    let yara = |name: &str, author: &str| {
        let m = std::str::from_utf8(MARKER).unwrap();
        format!("rule {name} {{ meta: author = \"{author}\" strings: $a = \"{m}\" condition: $a }}\n")
    };
    r.w("incoming/b.yar", (yara("B1", "Jane Example") + &yara("B2", "John <Sample>")).as_bytes());
    assert_eq!(r.raw(&["feeds", "import", "synth-b", &r.s("incoming")]).0, 0);
    let rules: String = (0..n).map(|i| format!("Alias.{i:04}:0:*:{}\n", hex(MARKER))).collect();
    r.w("etc/imvscan/rules.d/local.ndb", rules.as_bytes());
    r.compile();
    r
}

#[test]
fn the_text_report_names_every_provider_and_author_of_the_rules_it_leaves_out() {
    let r = many_aliases("left-out", 11);
    r.bad("tree/x.php");
    let scan = r.text(&["scan", "--format", "human", &r.s("tree")], 1);
    for text in [&scan, &r.text(&["report", "detections"], 0)] {
        let line = text.lines().find(|l| l.contains("Not shown: 3 more rules")).unwrap_or_else(|| panic!("{text}"));
        for want in ["local", "synth-b", "Jane Example", "John <Sample>"] {
            assert!(line.contains(want), "{want}: {line}");
        }
        assert!(!text.contains("b.yar:B1"), "the limit still holds: {text}");
    }
    // Nothing left out: nothing said.
    let r = many_aliases("all-shown", 1);
    r.bad("tree/x.php");
    let text = r.text(&["scan", "--format", "human", &r.s("tree")], 1);
    assert!(!text.contains("Not shown: "), "{text}");
}

#[test]
fn files_beyond_the_limit_are_attributed_too() {
    let r = many_aliases("left-out-files", 1);
    for i in 0..51 {
        r.bad(&format!("tree/f{i:03}.php"));
    }
    // Only the last file is not shown, and only it has this rule.
    r.w("etc/imvscan/rules.d/last.yar", b"rule Last { meta: author = \"Only Here\" strings: $a = \"last-file-only\" condition: $a }\n");
    r.w("tree/f050.php", b"last-file-only");
    r.compile();
    let scan = r.text(&["scan", "--format", "human", &r.s("tree")], 1);
    for text in [&scan, &r.text(&["report", "detections"], 0)] {
        let (_, end) = text.split_once("NOT SHOWN").unwrap_or_else(|| panic!("{text}"));
        let line = end.lines().take(2).collect::<String>();
        assert!(line.contains("1 more detected file") && line.contains("Only Here") && line.contains("local"), "{line}");
        assert!(!line.contains("synth-b"), "only what was left out: {line}");
    }
}

/// A repeated scan reads nothing. Its page says so, with the same numbers as the JSON report.
#[test]
fn the_html_page_says_what_was_reused_and_what_the_scan_used() {
    let r = Root::new("html-resources");
    r.w("etc/imvscan/rules.d/local.ndb", format!("T:0:*:{}\n", hex(MARKER)).as_bytes());
    r.compile();
    r.w("tree/a.txt", b"harmless a");
    r.w("tree/b.txt", b"harmless b");
    let section = |page: &str| {
        page.split("<h2>Resources and limits</h2>").nth(1).unwrap_or_else(|| panic!("{page}")).split("</table>").next().unwrap().to_string()
    };
    r.json(&["scan", &r.s("tree")], 0);
    let first = section(&r.text(&["report", "html"], 0));
    assert!(first.contains("none, every file was read in this scan"), "{first}");
    let v = r.json(&["scan", &r.s("tree")], 0);
    assert_eq!((v["counts"]["files_cache_hit"].as_u64(), v["metrics"]["bytes_read"].as_u64()), (Some(2), Some(0)));
    let second = section(&r.text(&["report", "html"], 0));
    assert!(second.contains("2 of 2 files are unchanged since an earlier scan") && second.contains("0.0 MiB of 0.0 MiB"), "{second}");
    assert!(second.contains(&format!("<th>Workers</th><td>{}</td>", v["resources"]["workers"])), "{second}");
}

#[test]
fn the_html_page_names_every_provider_and_author_of_the_rules_it_leaves_out() {
    let r = many_aliases("left-out-html", 101);
    r.bad("tree/x.php");
    r.raw(&["scan", &r.s("tree")]);
    let page = r.text(&["report", "html"], 0);
    let line = page.lines().find(|l| l.contains("3 more not shown")).unwrap_or_else(|| panic!("{page}"));
    let end = line.split("3 more not shown").nth(1).unwrap();
    for want in ["local", "synth-b", "Jane Example", "John &lt;Sample&gt;"] {
        assert!(end.contains(want), "{want}: {end}");
    }
}

#[test]
fn the_html_page_attributes_the_files_beyond_its_limit_too() {
    let r = many_aliases("left-out-html-files", 1);
    r.bad("tree/x.php");
    r.raw(&["scan", &r.s("tree")]);
    let report = fs::read_dir(r.p("var/lib/imvscan/reports")).unwrap().next().unwrap().unwrap().path();
    let mut v: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    let shown = v["files"][0].clone();
    let mut last = shown.clone();
    last["findings"] = serde_json::json!([{ "rule_id": "z", "provider": "synth-z", "engine": "yara", "author": "Only <Here>" }]);
    v["files"] = std::iter::repeat_n(shown, 1000).chain([last]).collect();
    fs::write(&report, v.to_string()).unwrap();
    let page = r.text(&["report", "html"], 0);
    assert!(page.contains("1 more detected files (providers: synth-z; rule authors: Only &lt;Here&gt;)"), "{}", &page[page.len() - 3000..]);
}
