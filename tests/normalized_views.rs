// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Rules for normalised content: one test per rule type, wrong-target, limit, cache and accounting tests
// Implements: ADR-038, ADR-014
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests with synthetic files
// =============================================================================
//! Body rules written for normalised text (ClamAV target type 7) or normalised HTML (3) run on
//! those views of a file and on nothing else. Every file and rule here is synthetic and harmless.

use std::fs;
use std::process::Command;

use imvscan::signatures::body::{BodyBuilders, HIT_BUDGET};
use imvscan::signatures::{Format, RuleTable, SourceCoverage, ndb};
use serde_json::{Value, json};

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        Root(r)
    }
    fn s(&self, rel: &str) -> String {
        self.0.join(rel).to_str().unwrap().to_string()
    }
    fn w(&self, rel: &str, d: &[u8]) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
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
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let (c, o, e) = self.raw(args);
        (c, serde_json::from_str(&o).unwrap_or_else(|x| panic!("{x}: {o} {e}")))
    }
    /// Development-mode scan of `tree` with the rules in `rules`.
    fn scan(&self, extra: &[&str]) -> (i32, Value) {
        let (rules, tree) = (self.s("rules"), self.s("tree"));
        self.json(&[&["scan", "--all", "--format", "json", "--rules", &rules], extra, &[&tree]].concat())
    }
}

fn file<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with(name)).unwrap_or_else(|| panic!("{name}: {v:#}"))
}

/// (rule name, view) of every finding of a file, sorted.
fn found(v: &Value, name: &str) -> Vec<(String, String)> {
    let mut r: Vec<_> = file(v, name)["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| (f["rule_name"].as_str().unwrap().to_string(), f["content_view"].as_str().unwrap_or("raw").to_string()))
        .collect();
    r.sort();
    r
}

fn pairs(want: &[(&str, &str)]) -> Vec<(String, String)> {
    want.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

/// The accounting of `.ndb` lines.
fn parse(lines: &str) -> SourceCoverage {
    let mut cov = SourceCoverage::new("t", std::path::Path::new("t.ndb"), Format::Ndb);
    ndb::parse_ndb(lines.as_bytes(), &mut cov, &mut BodyBuilders::default(), &mut RuleTable::default(), &mut |_, _, _| true);
    assert!(cov.reconciles(), "{cov:?}");
    cov
}

const TEXT: &str = "normalized_text";
const HTML: &str = "normalized_html";

#[test]
fn every_rule_type_matches_in_the_text_view() {
    let r = Root::new("types");
    // The file never contains any of these byte sequences as they are written in the rules.
    r.w("tree/a.txt", b"<?PHP\r\n\tSample_Marker  (\t'ONE',\n\n 'Two' );\r\n# END\x01-Of-Sample");
    let rules = [
        ("T.Fixed", hex(b"sample_marker ( 'one', 'two' );")),
        ("T.AnyByte", format!("{}??{}", hex(b"sample"), hex(b"marker ("))),
        ("T.HighNibble", format!("{}6?{}", hex(b"sample_m"), hex(b"rker ("))),
        ("T.LowNibble", format!("{}?1{}", hex(b"sample_m"), hex(b"rker ("))),
        ("T.Gap", format!("{}{{1-3}}{}", hex(b"sample_marker"), hex(b"'one'"))),
        ("T.GapMax", format!("{}{{-9}}{}", hex(b"'one'"), hex(b"'two'"))),
        ("T.GapExact", format!("{}{{2}}{}", hex(b"'one'"), hex(b"'two'"))),
        ("T.Bracket", format!("{}[1-4]{}", hex(b"("), hex(b"one', '"))),
        ("T.Parts", format!("{}*{}", hex(b"<?php sample"), hex(b"end-of-sample"))),
        ("T.PartsMin", format!("{}{{5-}}{}", hex(b"<?php sample"), hex(b"end-of-sample"))),
        ("T.Alias", hex(b"sample_marker ( 'one', 'two' );")),
    ];
    let text: String = rules.iter().map(|(n, h)| format!("{n}:7:*:{h}\n")).collect();
    r.w("rules/a.ndb", text.as_bytes());
    let (c, v) = r.scan(&[]);
    assert_eq!(c, 1, "{v:#}");
    let mut want: Vec<_> = rules.iter().map(|(n, _)| (*n, TEXT)).collect();
    want.sort();
    assert_eq!(found(&v, "a.txt"), pairs(&want), "{v:#}");
    let f = file(&v, "a.txt");
    assert_eq!(f["coverage"], "COMPLETE");
    assert_eq!(f["findings"][0]["engine"], "pattern", "existing keys are unchanged");
    assert_eq!(v["rule_coverage"]["rules_active"], rules.len());
    assert_eq!(v["rule_coverage"]["complete"], true, "{:#}", v["rule_coverage"]);
    assert_eq!(v["rules"]["unique_body_signatures"], rules.len() - 1, "the alias shares its data");
}

#[test]
fn every_rule_type_matches_in_the_html_views() {
    let r = Root::new("html");
    let page = b"<HTML>\n<Body  Class=\"Main\"><!-- Note -->Sample<B>Marker</B>\n\t&#102;our <!-- x -->  End</Body></HTML>";
    r.w("tree/a.html", page);
    let rules = [
        ("H.WithTags", hex(b"<body class=\"main\">sample<b>marker</b> four end</body>")),
        ("H.NoTags", hex(b"samplemarker four end")),
        ("H.AnyByte", format!("{}??{}", hex(b"sample"), hex(b"b>marker"))),
        ("H.HighNibble", format!("{}6?{}", hex(b"samplem"), hex(b"rker"))),
        ("H.LowNibble", format!("{}?1{}", hex(b"samplem"), hex(b"rker"))),
        ("H.Gap", format!("{}{{1-9}}{}", hex(b"marker"), hex(b"four"))),
        ("H.GapMax", format!("{}{{-9}}{}", hex(b"marker"), hex(b"four"))),
        ("H.GapExact", format!("{}{{1}}{}", hex(b"four"), hex(b"end"))),
        ("H.Bracket", format!("{}[1-4]{}", hex(b"b"), hex(b"marker"))),
        ("H.Parts", format!("{}*{}", hex(b"<html"), hex(b"end</body>"))),
        ("H.PartsMin", format!("{}{{5-}}{}", hex(b"<html"), hex(b"end</body>"))),
        ("H.Alias", hex(b"samplemarker four end")),
    ];
    let mut text: String = rules.iter().map(|(n, h)| format!("{n}:3:*:{h}\n")).collect();
    // Not in any view: the comment, and a sequence that needs both views at once.
    text += &format!("H.Comment:3:*:{}\nH.Mixed:3:*:{}*{}\n", hex(b"note"), hex(b"samplemarker"), hex(b"</body>"));
    r.w("rules/a.ndb", text.as_bytes());
    let (c, v) = r.scan(&[]);
    assert_eq!(c, 1, "{v:#}");
    let mut want: Vec<_> = rules.iter().map(|(n, _)| (*n, HTML)).collect();
    want.sort();
    // A rule that matches both views is one finding.
    assert_eq!(found(&v, "a.html"), pairs(&want), "{v:#}");
    assert_eq!(v["rule_coverage"]["complete"], true);
    assert_eq!(v["metrics"]["bytes_read"], page.len(), "one read of the file for all views");
}

#[test]
fn html_and_text_rules_do_not_replace_each_other() {
    let r = Root::new("html-text");
    let m = hex(b"marker one");
    r.w("rules/a.ndb", format!("Raw:0:*:{m}\nHtml:3:*:{m}\nText:7:*:{m}\n").as_bytes());
    // Split by a tag and a comment: only an HTML view joins the words.
    r.w("tree/tags.html", b"<div>MARKER<!-- x --> <b>ONE</b></div>");
    // An HTML page is text as well: both kinds of rules apply.
    r.w("tree/page.html", b"<div>MARKER\nONE</div>");
    r.w("tree/plain.txt", b"MARKER\nONE");
    r.w("tree/binary.html", &[&b"<div>MARKER\nONE</div>"[..], &[0u8; 64][..]].concat());
    let (_, v) = r.scan(&[]);
    assert_eq!(found(&v, "tags.html"), pairs(&[("Html", HTML)]), "{v:#}");
    assert_eq!(found(&v, "page.html"), pairs(&[("Html", HTML), ("Text", TEXT)]));
    assert_eq!(found(&v, "plain.txt"), pairs(&[("Text", TEXT)]), "not HTML");
    assert_eq!(found(&v, "binary.html"), pairs(&[]), "not text");
}

#[test]
fn a_rule_runs_only_on_the_content_it_was_written_for() {
    let r = Root::new("target");
    r.w("rules/a.ndb", format!("Raw:0:*:{}\nText:7:*:{}\n", hex(b"Marker  One"), hex(b"marker one")).as_bytes());
    r.w("tree/both.txt", b"Marker  One");
    // The bytes of the text rule, in files that are not text.
    let marker = b"marker one";
    r.w("tree/binary.bin", &[&[0u8; 64][..], marker, &[0u8; 64][..]].concat());
    r.w("tree/doc.pdf", &[b"%PDF-1.7\n", &marker[..]].concat());
    r.w("tree/pack.gz", &[&b"\x1f\x8b\x08"[..], &[2u8; 64], marker].concat());
    // The content decides, not the magic: this is text.
    r.w("tree/text.gz", &[&b"\x1f\x8b\x08 a text-like stream "[..], marker].concat());
    // The bytes of the raw rule after normalisation only: the raw rule must not match.
    r.w("tree/plain.txt", b"marker one");
    let (_, v) = r.scan(&[]);
    assert_eq!(found(&v, "both.txt"), pairs(&[("Raw", "raw"), ("Text", TEXT)]), "{v:#}");
    assert_eq!(found(&v, "plain.txt"), pairs(&[("Text", TEXT)]));
    assert_eq!(found(&v, "text.gz"), pairs(&[("Text", TEXT)]));
    for f in ["binary.bin", "doc.pdf", "pack.gz"] {
        assert_eq!(found(&v, f), pairs(&[]), "{f}: {v:#}");
    }
    assert_eq!(file(&v, "doc.pdf")["coverage"], "NOT_UNPACKED", "not looked into, so never COMPLETE");
    let raw = file(&v, "both.txt")["findings"].as_array().unwrap().iter().find(|f| f["rule_name"] == "Raw").unwrap();
    assert!(raw.get("content_view").is_none(), "absent for a match on the file's bytes: {raw}");
}

#[test]
fn rules_that_cannot_run_stay_unsupported_and_counted() {
    let m = hex(b"marker");
    let cov = parse(&format!(
        "Ok:7:*:{m}\nOff:7:0:{m}\nEof:7:EOF-9:{m}\nShift:7:4,8:{m}\nCaps:7:*:{}\nLf:7:*:{}\nAlt:7:*:{m}(61|62){m}\nLevel:7:*:{m}:1:99\nBad:7:*:{m}0\nPe:1:*:{m}\n",
        hex(b"Marker"),
        hex(b"marker\n"),
    ));
    assert_eq!(cov.native_supported, 1, "{cov:?}");
    let want = json!({ "alternation": 1, "max_flevel": 1, "normalized_offset": 3, "normalized_unmatchable": 2, "target_type_1_pe": 1 });
    assert_eq!(serde_json::to_value(&cov.unsupported).unwrap(), want);
    assert_eq!(cov.invalid_total(), 1);

    let cov = parse(&format!(
        "Ok:3:*:{m}\nOff:3:0:{m}\nCaps:3:*:{}\nScript:3:*:{}\nTextOk:7:*:{}\n",
        hex(b"Marker"),
        hex(b"var n001=1"),
        hex(b"var n001=1"),
    ));
    assert_eq!(cov.native_supported, 2, "{cov:?}");
    let want = json!({ "normalized_offset": 1, "normalized_script": 1, "normalized_unmatchable": 1 });
    assert_eq!(serde_json::to_value(&cov.unsupported).unwrap(), want);

    // A scan with a skipped rule says so and the rule does not match raw content instead.
    let r = Root::new("unsupported");
    r.w("rules/a.ndb", format!("Ok:7:*:{}\nOff:7:0:{m}\nCaps:7:*:{}\n", hex(b"other"), hex(b"Marker")).as_bytes());
    r.w("tree/a.txt", b"marker Marker");
    let (c, v) = r.scan(&[]);
    assert_eq!((c, found(&v, "a.txt")), (0, vec![]), "{v:#}");
    assert_eq!((&v["rule_coverage"]["rules_active"], &v["rule_coverage"]["rules_unsupported"]), (&json!(1), &json!(2)));
}

#[test]
fn an_exclusion_list_removes_a_text_rule() {
    let r = Root::new("excluded");
    r.w("rules/a.ndb", format!("Keep:7:*:{0}\nDrop:7:*:{0}\n", hex(b"marker")).as_bytes());
    r.w("rules/a.ign2", b"Drop\n");
    r.w("tree/a.txt", b"MARKER");
    let (_, v) = r.scan(&[]);
    assert_eq!(found(&v, "a.txt"), pairs(&[("Keep", TEXT)]), "{v:#}");
}

#[test]
fn a_file_over_a_limit_is_incomplete_never_clean() {
    // Size: no view is built from a part of a file.
    let r = Root::new("size");
    r.w("rules/a.ndb", format!("Text:7:*:{}\n", hex(b"marker one")).as_bytes());
    r.w("tree/fits.txt", &[&b"MARKER \n ONE"[..], &[b' '; 88][..]].concat());
    r.w("tree/large.txt", &[&b"MARKER \n ONE"[..], &[b' '; 89][..]].concat());
    let (_, v) = r.scan(&["--max-body-size", "100"]);
    assert_eq!(found(&v, "fits.txt"), pairs(&[("Text", TEXT)]), "{v:#}");
    let f = file(&v, "large.txt");
    assert_eq!((&f["verdict"], &f["coverage"], &f["reasons"]), (&json!("NOT_EVALUATED"), &json!("PARTIAL"), &json!(["size_limit"])));

    // Matching work. Two-byte rules that never verify: each "ab" counts one hit per rule.
    let r = Root::new("budget");
    let n = 10;
    let rules = |target: u32, tail: u8| -> String {
        (0..n).map(|i| format!("B{target}.{i}:{target}:*:6162{{{}}}{tail:02x}{tail:02x}\n", i + 1)).collect()
    };
    r.w("rules/a.ndb", rules(7, b'#').as_bytes());
    r.w("tree/a.txt", &b"AB".repeat(HIT_BUDGET / n + 1));
    let (c, v) = r.scan(&["--max-body-size", "16777216"]);
    let f = file(&v, "a.txt");
    assert_eq!((c, &f["coverage"], &f["reasons"]), (2, &json!("PARTIAL"), &json!(["match_budget"])), "{f}");

    // One budget per file: raw content and view each stay below it, together they do not.
    r.w("tree/a.txt", &b"ab".repeat(HIT_BUDGET / n * 6 / 10));
    let (c, v) = r.scan(&["--max-body-size", "16777216"]);
    assert_eq!((c, &file(&v, "a.txt")["coverage"]), (0, &json!("COMPLETE")), "{v:#}");
    r.w("rules/a.ndb", format!("{}{}", rules(7, b'#'), rules(0, b'#')).as_bytes());
    let (c, v) = r.scan(&["--max-body-size", "16777216"]);
    let f = file(&v, "a.txt");
    assert_eq!((c, &f["coverage"], &f["reasons"]), (2, &json!("PARTIAL"), &json!(["match_budget"])), "{f}");
}

#[test]
fn cached_results_keep_the_view_and_older_ones_are_not_reused() {
    let r = Root::new("cache");
    r.w("etc/imvscan/rules.d/a.ndb", format!("Text:7:*:{}\n", hex(b"marker one")).as_bytes());
    r.w("tree/a.txt", b"MARKER\nONE");
    r.w("tree/b.txt", b"nothing");
    let (c, _, e) = r.raw(&["signatures", "compile"]);
    assert_eq!(c, 0, "{e}");
    let scan = || r.json(&["scan", "--all", "--format", "json", &r.s("tree")]);
    let (_, v) = scan();
    assert_eq!(found(&v, "a.txt"), pairs(&[("Text", TEXT)]), "{v:#}");
    let (_, v) = scan();
    assert_eq!(file(&v, "a.txt")["cache"], "hit", "{v:#}");
    assert_eq!(found(&v, "a.txt"), pairs(&[("Text", TEXT)]), "the view is stored with the finding");
    let (_, o, _) = r.raw(&["scan", "--all", "--format", "human", &r.s("tree")]);
    assert!(o.contains("(in normalized text)"), "human report: {o}");
    let (_, o, _) = r.raw(&["report", "detections"]);
    assert!(o.contains("(in normalized text)"), "human detections report: {o}");

    // What a binary without these views stored: a complete "no match" for both files.
    let m: imvscan::generation::GenManifest =
        serde_json::from_slice(&fs::read(r.s("var/lib/imvscan/signatures/generations/000001/manifest.json")).unwrap()).unwrap();
    let store = |running: &str, findings: &str| {
        let fp = imvscan::generation::fingerprints_for(&m, 8 * 1024 * 1024, running);
        let db = rusqlite::Connection::open(r.s("var/lib/imvscan/db/state.sqlite")).unwrap();
        let sql = "UPDATE cache SET hash_fp = ?1, body_fp = ?2, yara_fp = ?3, findings = ?4";
        assert_eq!(db.execute(sql, [&fp.hash, &fp.body, &fp.yara, findings]).unwrap(), 2);
    };
    store(&format!("{}+rs4", env!("CARGO_PKG_VERSION")), "[]");
    let (_, v) = scan();
    for f in ["a.txt", "b.txt"] {
        assert!(file(&v, f).get("cache").is_none(), "{f} is scanned again: {v:#}");
    }
    assert_eq!(found(&v, "a.txt"), pairs(&[("Text", TEXT)]));
    // The same record under the running identity would be served: the identity decides.
    let stored = serde_json::json!({ "findings": [], "php": imvscan::intel::php::Php::NoCode.stored() });
    store(&imvscan::generation::engine_identity(), &stored.to_string());
    let (_, v) = scan();
    assert_eq!(file(&v, "b.txt")["cache"], "hit", "{v:#}");
}

/// Every way to read the report names the view, and a second scan of the same file finds
/// nothing new.
#[test]
fn every_report_names_the_view() {
    let r = Root::new("reports");
    r.w("etc/imvscan/rules.d/a.ndb", format!("T:7:*:{}\n", hex(b"marker one")).as_bytes());
    r.w("tree/a.txt", b"Marker\t ONE");
    assert_eq!(r.raw(&["signatures", "compile"]).0, 0);
    let tree = r.s("tree");
    let (c, human, e) = r.raw(&["scan", "--format", "human", &tree]);
    assert_eq!(c, 1, "{e}");
    assert_eq!(r.raw(&["scan", &tree]).0, 1);
    let out = |a: &[&str]| r.raw(a).1;
    let (latest, page) = (out(&["report", "latest"]), out(&["report", "html"]));
    for t in [&human, &latest, &page] {
        assert!(t.contains("1 file detected (1 rule match, 1 in normalized text or html)"), "{t}");
    }
    for t in [&human, &out(&["report", "detections"]), &page] {
        assert!(t.contains(" (in normalized text)"), "{t}");
    }
    let compared = out(&["report", "compare"]);
    assert!(compared.contains("0 new, 1 still present, 0 gone") && compared.contains("(match in normalized text)"), "{compared}");
    assert!(page.contains("(match in normalized text)"), "{page}");
    let (_, v) = r.json(&["report", "compare", "--json"]);
    assert_eq!(v["comparison"]["changes"]["still_present"]["files"][0]["content_views"], json!([TEXT]));
}

/// Control characters or a planted archive magic do not take a script away from the rules for
/// normalised content.
#[test]
fn planted_bytes_do_not_hide_a_script() {
    let r = Root::new("planted");
    r.w("rules/a.ndb", format!("Text:7:*:{}\nHtml:3:*:{}\n", hex(b"marker one"), hex(b"marker two")).as_bytes());
    let script = &b"<?php MARKER  One; ?><div>MARKER <b>Two</b></div>"[..];
    let noise = [1u8; 5000];
    let mut ustar = [script, &[b' '; 400]].concat();
    ustar[257..262].copy_from_slice(b"ustar");
    let want = pairs(&[("Html", HTML), ("Text", TEXT)]);
    for (name, body) in [
        ("plain.php", script.to_vec()),
        ("tar.php", ustar),
        ("after.php", [script, &noise].concat()),
        ("before.php", [&noise, script].concat()),
        ("cpio.php", [&b"070707"[..], &[b'7'; 70], script].concat()),
    ] {
        r.w(&format!("tree/{name}"), &body);
    }
    r.w("tree/binary.bin", &[&noise[..], b"marker one"].concat());
    let (_, v) = r.scan(&[]);
    for f in ["plain.php", "tar.php", "after.php", "before.php", "cpio.php"] {
        assert_eq!(found(&v, f), want, "{f}: {v:#}");
    }
    assert_eq!(found(&v, "binary.bin"), pairs(&[]), "no script");
    // What was recognised as an archive is still reported as one.
    for (f, format) in [("tar.php", "tar"), ("cpio.php", "cpio")] {
        assert_eq!(
            (&file(&v, f)["coverage"], &file(&v, f)["reasons"]),
            (&json!("NOT_UNPACKED"), &json!([{ "container_not_unpacked": format }]))
        );
    }
}

/// The time limit of the scan can pass at any check while the content rules run: the file is then
/// PARTIAL and says that its content was not finished and why, once each, never clean.
#[test]
fn content_rules_stopped_midway_are_incomplete() {
    use imvscan::config::Config;
    use imvscan::engine::{ScanOptions, scan};
    use imvscan::governor::{Ceilings, FakeClock, GovernorHandle, JobClass, LimitPolicy, NoTelemetry, Preset};
    use imvscan::model::Reason;
    let r = Root::new("stopped");
    r.w("tree/a.html", b"<div>marker</div>");
    for rules in ["Raw:0:*:", "Text:7:*:", "Html:3:*:"] {
        r.w("rules/a.ndb", format!("{rules}{}\n", hex(b"other")).as_bytes());
        let rs = imvscan::signatures::load_dir(&r.0.join("rules")).unwrap();
        let (mut cut, mut whole) = (0, 0);
        for readings in 1..80 {
            let clock = FakeClock::new();
            clock.step_per_reading(std::time::Duration::from_nanos(1_000_000_000 / readings));
            let mut cfg = Config::default();
            cfg.scan.workers = 1;
            cfg.scan.max_duration_s = 1;
            let g = GovernorHandle::with_clock(Preset::Manual, 1, Ceilings::default(), Box::new(NoTelemetry), clock.clock()).unwrap();
            let job = g.job_budget(JobClass::Reader, LimitPolicy::from_config(&cfg), imvscan::platform::CancelToken::new());
            for f in scan(&[r.0.join("tree")], &rs, &ScanOptions::governed(&job)) {
                if f.is_incomplete() {
                    assert_eq!(f.reasons, [Reason::DeadlineReached, Reason::ContentIncomplete], "{rules} {readings}");
                    cut += 1;
                } else {
                    whole += 1;
                }
            }
        }
        assert!(cut > 0 && whole > 0, "{rules} {cut} {whole}");
    }
}

/// A file that rules found in its normalised text is made to look binary: the rules for text do
/// not see it any more, and that is said instead of "gone". An emptied file has nothing left to see.
#[test]
fn a_lost_view_is_not_verified_and_a_cleaned_file_is_gone() {
    let r = Root::new("lost");
    r.w("etc/imvscan/rules.d/a.ndb", format!("T:7:*:{}\n", hex(b"marker one")).as_bytes());
    assert_eq!(r.raw(&["signatures", "compile"]).0, 0);
    let script = &b"/* Marker\t ONE */ var a = 1;"[..];
    for f in ["binary.js", "clean.js", "emptied.js", "removed.js", "tar.js"] {
        r.w(&format!("tree/{f}"), script);
    }
    let tree = r.s("tree");
    assert_eq!(r.raw(&["scan", "--format", "json", &tree]).0, 1);
    r.w("tree/binary.js", &[&b"/*"[..], &[1; 5000], b"*/", script].concat());
    r.w("tree/clean.js", b"var a = 1;");
    r.w("tree/emptied.js", b"");
    r.w("tree/tar.js", &[&[1; 257][..], b"ustar", &[1; 300], script].concat());
    fs::remove_file(r.0.join("tree/removed.js")).unwrap();
    assert_eq!(r.raw(&["scan", "--format", "json", &tree]).0, 0);
    let (_, v) = r.json(&["report", "compare", "--json"]);
    let list = |k: &str| -> Vec<(String, Value)> {
        let l = v["comparison"]["changes"][k]["files"].as_array().unwrap();
        l.iter().map(|f| (f["path"].as_str().unwrap().rsplit('/').next().unwrap().to_string(), f["reason"].clone())).collect()
    };
    assert_eq!(list("gone"), ["clean.js", "emptied.js", "removed.js"].map(|f| (f.to_string(), Value::Null)), "{v:#}");
    let want = [("binary.js".to_string(), json!("normalized_view_missing")), ("tar.js".into(), json!("container_not_unpacked"))];
    assert_eq!(list("not_verified"), want, "{v:#}");
}
