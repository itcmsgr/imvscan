// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: PHP analysis end to end: the SUSPICIOUS verdict, exit codes, limits, cache, reports, history and memory
// Implements: ADR-014, ADR-072, SEC-001, SEC-013
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — end-to-end tests with synthetic files
// =============================================================================
//! The PHP analysis of `imvscan scan` end to end, on synthetic harmless files in a portable root: the
//! SUSPICIOUS verdict, what stays informational, and that a strong finding never ends with exit 0. The
//! structures themselves are unit-tested in `src/intel/php`.

use std::fs;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use imvscan::intel::php::MEMORY_PER_WORKER;
use serde_json::{Value, json};

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

const MARK: &[u8] = b"php-analysis-test-marker";
/// Suspicious: request data is run.
const RUNS: &[u8] = b"<?php\n$a = $_POST['a'];\nsystem($a);\n";
/// Informational: request data decides what is included.
const INCLUDES: &[u8] = b"<?php\ninclude 'pages/' . $_GET['a'] . '.php';\n";

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        fs::create_dir_all(r.join("tree")).unwrap();
        let r = Root(r);
        let hex: String = MARK.iter().map(|x| format!("{x:02x}")).collect();
        for dir in ["rules", "etc/imvscan/rules.d"] {
            r.w(&format!("{dir}/local.ndb"), format!("Test.Marker:0:*:{hex}\n").as_bytes());
        }
        r
    }
    /// With an active generation: scans have a record, a report and the incremental cache.
    fn compiled(tag: &str) -> Self {
        let r = Root::new(tag);
        assert!(r.cmd(&["signatures", "compile"]).output().unwrap().status.success());
        r
    }
    fn w(&self, rel: &str, d: &[u8]) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args);
        c
    }
    fn text(&self, args: &[&str]) -> String {
        String::from_utf8(self.cmd(args).output().unwrap().stdout).unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        let t = self.text(args);
        serde_json::from_str(&t).unwrap_or_else(|e| panic!("{args:?}: {e}: {t}"))
    }
    fn tree(&self) -> String {
        self.0.join("tree").to_str().unwrap().to_string()
    }
    /// `scan` of the tree with the development rules (stateless).
    fn scan_cmd(&self, extra: &[&str]) -> Command {
        let mut c = self.cmd(&["scan", "--rules"]);
        c.arg(self.0.join("rules")).args(extra).arg(self.tree());
        c
    }
    fn scan(&self, extra: &[&str]) -> (i32, Value) {
        report(self.scan_cmd(extra).output().unwrap())
    }
    /// `scan` of the tree with the active generation.
    fn scan_stateful(&self, extra: &[&str]) -> (i32, Value) {
        report(self.cmd(&["scan"]).args(extra).arg(self.tree()).output().unwrap())
    }
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.0.join("var/lib/imvscan/db/state.sqlite")).unwrap()
    }
}

fn report(o: Output) -> (i32, Value) {
    let v = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("no report: {}", String::from_utf8_lossy(&o.stderr)));
    (o.status.code().unwrap_or(-1), v)
}

fn result(r: &(i32, Value)) -> (i32, &str) {
    (r.0, r.1["result"].as_str().unwrap())
}

/// Structures, harmless code, broken code, hostile code, binary data, an archive and a detection.
fn mixed(r: &Root) {
    r.w("tree/a/run.php", RUNS);
    r.w("tree/a/call.phtml", b"<?= $_GET['f']('x') ?>");
    r.w("tree/a/template.php", b"<?php ob_start(); eval('?>' . $this->compile($t)); echo base64_decode('iVBORw0KGgo=');");
    r.w("tree/a/open.php", b"<?php eval($_POST['a']); $x = 'open");
    r.w("tree/a/deep.php", format!("<?php {}", "[".repeat(50_000)).as_bytes());
    r.w("tree/a/line.php", format!("<?php $a = '{}';", "x".repeat(1 << 20)).as_bytes());
    r.w("tree/a/image.png", b"\x89PNG\r\n\x1a\n\0\0\0\0\0\0\0\0\0\0<?= eval($_POST['a']) ?>");
    r.w("tree/a/archive.zip", b"PK\x03\x04\x14\0\0\0\0\0<?php eval($_POST['a']);");
    r.w("tree/a/text.txt", b"eval($_POST['a']);");
    r.w("tree/a/README.md", b"# Manual\n<?php echo 1;\nThat's all");
    r.w("tree/a/empty.php", b"");
    r.w("tree/b/detected.php", &[RUNS, b"// ", MARK].concat());
}

/// A line that looks like the start of a PDF takes no check away from code: the rules, the PHP analysis and the exit code stay. The
/// file is only counted as a PDF too.
#[test]
fn the_mark_of_a_pdf_in_code_takes_no_check_away() {
    let r = Root::new("pdf-mark");
    let mark = b"<?php /*\n%PDF-1.4\n*/ ?>";
    let harmless = b"<?php echo date('Y');";
    for (name, code) in [("run.php", RUNS), ("page.php", &harmless[..])] {
        r.w(&format!("tree/plain/{name}"), code);
        r.w(&format!("tree/marked/{name}"), &[&mark[..], code].concat());
    }
    let js = |head: &str| [head.as_bytes(), b"var a = 1; // ", MARK].concat();
    r.w("tree/plain/a.js", &js(""));
    r.w("tree/marked/a.js", &js("/*\n%PDF-1.4\n*/\n"));
    let (code, v) = r.scan(&["--all"]);
    assert_eq!(code, 1);
    let of = |p: &str| v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with(p)).unwrap();
    for (name, verdict) in [("run.php", "SUSPICIOUS"), ("a.js", "DETECTED")] {
        let (plain, marked) = (of(&format!("plain/{name}")), of(&format!("marked/{name}")));
        assert_eq!((&plain["verdict"], &marked["verdict"]), (&Value::from(verdict), &Value::from(verdict)), "{name}");
        assert_eq!((&plain["coverage"], &marked["coverage"]), (&Value::from("COMPLETE"), &Value::from("NOT_UNPACKED")), "{name}");
        let rules = |f: &Value| f["findings"].as_array().map(|x| x.iter().map(|x| x["rule_name"].clone()).collect::<Vec<_>>());
        assert_eq!(rules(plain), rules(marked), "{name}");
    }
    assert_eq!(
        (&of("plain/page.php")["verdict"], &of("marked/page.php")["verdict"]),
        (&Value::from("NO_MATCH"), &Value::from("NOT_EVALUATED"))
    );
    assert_eq!(v["php_analysis"]["files_analysed"], 4, "{}", v["php_analysis"]);
}

/// Path below the tree, verdict and coverage of every file.
fn verdicts(r: &Root, v: &Value) -> Vec<(String, String, String)> {
    let tree = r.tree() + "/";
    let t = |f: &Value, k: &str| f[k].as_str().unwrap().to_string();
    let files = v["files"].as_array().unwrap();
    files.iter().map(|f| (t(f, "path").strip_prefix(&tree).unwrap().into(), t(f, "verdict"), t(f, "coverage"))).collect()
}

#[test]
fn detected_suspicious_and_informational_stay_apart() {
    let r = Root::new("all");
    mixed(&r);
    let (off_code, off) = r.scan(&["--all", "--no-php-analysis"]);
    let (on_code, on) = r.scan(&["--all"]);
    assert_eq!((off_code, on_code), (1, 1));
    // The analysis takes nothing from the rules.
    for k in ["files_detected", "findings", "files_scanned", "detections_by_provider"] {
        assert_eq!(off["counts"][k], on["counts"][k], "{k}");
    }
    assert_eq!(off["metrics"]["bytes_read"], on["metrics"]["bytes_read"], "nothing more is read");
    let of = |p: &str| verdicts(&r, &on).into_iter().find(|(x, ..)| x == p).map(|(_, v, c)| format!("{v} {c}")).unwrap();
    for (path, want) in [
        ("a/run.php", "SUSPICIOUS COMPLETE"),
        ("a/open.php", "SUSPICIOUS PARTIAL"),
        ("a/archive.zip", "SUSPICIOUS NOT_UNPACKED"),
        ("a/deep.php", "NOT_EVALUATED PARTIAL"),
        ("a/call.phtml", "NO_MATCH COMPLETE"),
        ("a/template.php", "NO_MATCH COMPLETE"),
        ("a/image.png", "NO_MATCH COMPLETE"),
        ("a/README.md", "NO_MATCH COMPLETE"),
        ("b/detected.php", "DETECTED COMPLETE"),
    ] {
        assert_eq!(of(path), want, "{path}");
    }
    // One file counts once, and the two numbers are added only as the files to review.
    assert_eq!((&on["counts"]["files_detected"], &on["counts"]["files_suspicious"]), (&json!(1), &json!(3)));
    assert_eq!((&on["summary"]["files_suspicious"], &on["summary"]["files_to_review"]), (&json!(3), &json!(4)));
    assert_eq!(
        (&on["counts"]["by_verdict"]["SUSPICIOUS"], &on["counts"]["incomplete_by_reason"]["php_analysis_incomplete"]),
        (&json!(3), &json!(2))
    );
    let file = |p: &str| on["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with(p)).unwrap();
    let reason = "Data from the web request is run as PHP code or as a command";
    let evidence = json!([{ "evidence": "php_data_flow", "structure": "request_data_reaches_execution", "line": 3, "source_line": 2, "reason": reason }]);
    assert_eq!(file("/run.php")["suspicious"], evidence);
    assert!(file("/run.php").get("findings").is_none() && file("/run.php")["sha256"].is_string() && file("/run.php")["owner"].is_object());
    assert_eq!(file("/detected.php")["suspicious"], evidence, "a detected file keeps the second reason");
    assert!(file("/call.phtml").get("suspicious").is_none());
    let p = &on["php_analysis"];
    assert_eq!((&p["files_observed"], &p["files_with_suspicious"], &p["files_with_informational"]), (&json!(5), &json!(4), &json!(1)));
    let level = |i: usize| p["files"][i]["observations"][0]["level"].as_str().unwrap();
    assert_eq!((level(0), level(1)), ("suspicious", "informational"));
    let limits: Vec<_> = p["incomplete_files"].as_array().unwrap().iter().map(|f| f["limit"].as_str().unwrap()).collect();
    assert_eq!((limits, p["files_incomplete"].as_u64()), (vec!["nesting", "unterminated"], Some(2)));
    assert_eq!(p["documents_unterminated"], 1, "a manual that quotes PHP code");
    let sum = ["files_analysed", "files_without_php", "files_not_fully_read"].iter().map(|k| p[*k].as_u64().unwrap());
    assert_eq!(Some(sum.sum::<u64>()), on["counts"]["files_scanned"].as_u64(), "every file is accounted for");
}

#[test]
fn the_exit_code_follows_the_strongest_finding() {
    let deep = format!("<?php {}", "(".repeat(50_000));
    let r = Root::new("codes");
    r.w("tree/ok.php", b"<?php echo 1;");
    assert_eq!(result(&r.scan(&[])), (0, "COMPLETE_NO_MATCH"));
    r.w("tree/include.php", INCLUDES);
    let weak = r.scan(&["--observations"]);
    assert_eq!((result(&weak), &weak.1["counts"]["files_suspicious"]), ((0, "COMPLETE_NO_MATCH"), &json!(0)), "informational only");
    assert!(weak.1["files"].as_array().unwrap().is_empty());
    r.w("tree/deep.php", deep.as_bytes());
    let v = r.scan(&[]);
    assert_eq!(result(&v), (2, "INCOMPLETE"), "code that was not analysed is never 'nothing found'");
    assert_eq!(v.1["files"][0]["reasons"], json!([{ "php_analysis_incomplete": "nesting" }]));
    r.w("tree/run.php", RUNS);
    let v = r.scan(&[]);
    assert_eq!((result(&v), &v.1["summary"]["file_coverage"]), ((1, "SUSPICIOUS"), &json!("PARTIAL")));
    r.w("tree/hit.txt", MARK);
    assert_eq!(result(&r.scan(&[])), (1, "DETECTED"));
}

#[test]
fn without_the_analysis_the_number_is_unknown_and_the_report_says_so() {
    let r = Root::compiled("off");
    r.w("tree/run.php", RUNS);
    let v = r.scan_stateful(&["--no-php-analysis"]);
    assert_eq!(result(&v), (0, "COMPLETE_NO_MATCH"));
    let v = v.1;
    assert!(v["counts"]["files_suspicious"].is_null() && v["summary"]["files_suspicious"].is_null() && v.get("php_analysis").is_none());
    assert_eq!(v["options"]["php_analysis"], false);
    let not_run = json!({ "code": "php_analysis_not_run", "kind": "analysis", "count": null,
        "text": "Suspicious PHP code: the PHP analysis was switched off (--no-php-analysis)" });
    assert!(v["overview"]["not_checked"].as_array().unwrap().contains(&not_run), "{:#}", v["overview"]);
    assert!(r.json(&["report", "list", "--json"])["scans"][0]["files_suspicious"].is_null());
    let latest = r.text(&["report", "latest"]);
    assert!(
        latest.contains("Suspicious      : not known: the PHP analysis did not run") && latest.contains("suspicious unknown"),
        "{latest}"
    );
    let stats = r.json(&["stats", "--json"]);
    assert_eq!((&stats["files"]["suspicious"], &stats["files"]["scans_without_suspicious_count"]), (&Value::Null, &json!(1)));
    assert!(!r.text(&["metrics", "show"]).contains("imvscan_last_scan_files_suspicious "), "no sample for an unknown number");
    let human = r.text(&["scan", "--no-php-analysis", "--format", "human", &r.tree()]);
    assert!(human.contains("PHP analysis off"), "{human}");
    // The earlier switch is accepted and changes nothing; both together contradict each other.
    assert_eq!(result(&r.scan(&["--php-analysis"])), (1, "SUSPICIOUS"));
    let both = r.scan_cmd(&["--php-analysis", "--no-php-analysis"]).output().unwrap();
    assert_eq!((both.status.code(), both.stdout.len()), (Some(3), 0));
}

#[test]
fn the_result_is_the_same_for_any_number_of_workers() {
    let r = Root::new("workers");
    mixed(&r);
    for i in 0..200 {
        r.w(&format!("tree/c/{i}.php"), if i % 3 == 0 { RUNS } else { b"<?php echo 1;" });
    }
    let of = |w: &str| {
        let v = r.scan(&["--workers", w]).1;
        (v["php_analysis"].clone(), v["files"].clone(), v["counts"].clone())
    };
    let one = of("1");
    assert_eq!((&one.0["files_observed"], &one.2["files_suspicious"]), (&json!(72), &json!(70)));
    for w in ["2", "7", "16"] {
        assert!(of(w) == one, "{w} workers");
    }
}

#[test]
fn text_and_html_show_suspicious_files_in_a_section_of_their_own() {
    let r = Root::compiled("views");
    for i in 0..55 {
        r.w(&format!("tree/{i:02}<b>\x1b.php"), RUNS);
    }
    for i in 0..25 {
        r.w(&format!("tree/inc/{i:02}.php"), INCLUDES);
    }
    r.w("tree/hit.php", &[RUNS, b"// ", MARK].concat());
    let text = r.text(&["scan", "--format", "human", &r.tree()]);
    for want in [
        "Result          : Rules matched in 1 file. The PHP analysis found suspicious code in 55 files more.  [DETECTED, exit 1]",
        "Detected        : 1 file  (1 rule match)\n  Suspicious      : 55 files  (81 files with PHP code analysed)\n  Files to review : 56 files\n  \
         Every file      : DETECTED 1, SUSPICIOUS 55, NO DETECTION 25, NOT FULLY CHECKED 0, ERROR 0\n",
        "SUSPICIOUS : ",
        "  Code     : line 3: Data from the web request is run as PHP code or as a command (the data comes from line 2)  [PHP data flow]",
        "NOT SHOWN  : 5 more suspicious files; the JSON report",
        "PHP ANALYSIS, informational: 25 files\n",
        "Line 2: Data from the web request decides which file is included",
        "5 files more with such structures, not shown here",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert_eq!((text.matches("\nSUSPICIOUS : ").count(), text.matches("  STRUCTURE  ").count()), (50, 20));
    assert!(!text.contains('\x1b') && !text.contains("CLEAN"), "{text}");
    let page = r.text(&["report", "html"]);
    for want in [
        "<h2>Detected files (1)</h2>",
        "<h2>Suspicious files (55)</h2>",
        "<th>Suspicious code</th>",
        "<h2>PHP analysis, informational (25)</h2>",
        "&lt;b&gt;",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("<b>") && !page.contains('\x1b'));
    let list = r.text(&["report", "detections", "--limit", "2"]);
    assert_eq!((list.matches("DETECTED   : ").count(), list.matches("SUSPICIOUS : ").count()), (1, 2), "{list}");
    assert!(list.contains("Detected   : 1 file\nSuspicious : 55 files\n"), "{list}");
    let v = r.json(&["report", "detections", "--json"]);
    assert_eq!((v["files"].as_array().unwrap().len(), v["suspicious_files"].as_array().unwrap().len()), (1, 55));
}

/// A stored result keeps the finding, and a record that cannot have it is no answer.
#[test]
fn the_cache_never_turns_a_strong_finding_into_nothing() {
    let r = Root::compiled("cache");
    r.w("tree/run.php", RUNS);
    r.w("tree/inc.php", INCLUDES);
    r.w("tree/a.txt", b"text");
    let first = r.scan_stateful(&[]);
    assert_eq!(result(&first), (1, "SUSPICIOUS"));
    let again = r.scan_stateful(&[]);
    assert_eq!((result(&again), &again.1["counts"]["files_cache_hit"]), ((1, "SUSPICIOUS"), &json!(3)));
    assert_eq!(again.1["files"][0]["suspicious"], first.1["files"][0]["suspicious"]);
    assert_eq!(again.1["files"][0]["sha256"], first.1["files"][0]["sha256"]);
    let p = &again.1["php_analysis"];
    assert_eq!((&p["files_reused_from_cache"], &p["files_observed"], &p["complete"]), (&json!(3), &json!(2), &json!(true)));
    // Only hash rules changed: the stored analysis stays with the record that is written again.
    r.w("etc/imvscan/rules.d/more.hdb", b"00000000000000000000000000000000:999999:Test.Hash\n");
    assert!(r.cmd(&["signatures", "compile"]).output().unwrap().status.success());
    for (hit, re) in [(0, 3), (3, 0)] {
        let v = r.scan_stateful(&[]);
        let c = &v.1["counts"];
        assert_eq!((result(&v), &c["files_cache_hit"], &c["files_hash_reevaluated"]), ((1, "SUSPICIOUS"), &json!(hit), &json!(re)));
    }
    // Records of an older version, of another version of the analysis, of a scan without it, and damaged ones.
    let change = |sql: &str| assert_eq!(r.db().execute(sql, []).unwrap(), 3);
    for sql in [
        "UPDATE cache SET findings = '[]'",
        "UPDATE cache SET findings = '{\"findings\":[],\"not_unpacked\":\"zip\"}'",
        "UPDATE cache SET findings = replace(findings, '\"version\":', '\"version\":9')",
        "UPDATE cache SET findings = '{\"findings\":[],\"php\":{\"version\":1}}'",
    ] {
        change(sql);
        let v = r.scan_stateful(&[]);
        assert_eq!((result(&v), &v.1["counts"]["files_cache_hit"]), ((1, "SUSPICIOUS"), &json!(0)), "{sql}");
    }
    // Without the analysis the stored findings are not shown as if it had run, and are not lost.
    let v = r.scan_stateful(&["--no-php-analysis"]);
    assert_eq!((result(&v), &v.1["counts"]["files_cache_hit"]), ((0, "COMPLETE_NO_MATCH"), &json!(3)));
    assert_eq!(result(&r.scan_stateful(&["--no-php-analysis", "--full"])), (0, "COMPLETE_NO_MATCH"));
    let v = r.scan_stateful(&[]);
    assert_eq!((result(&v), &v.1["counts"]["files_cache_hit"]), ((1, "SUSPICIOUS"), &json!(0)), "that record has no analysis");
}

#[test]
fn a_failure_to_save_keeps_exit_1() {
    let r = Root::compiled("save");
    r.w("tree/run.php", RUNS);
    // The report cannot be written.
    let reports = r.0.join("var/lib/imvscan/reports");
    let _ = fs::remove_dir_all(&reports);
    fs::write(&reports, b"in the way").unwrap();
    let o = r.cmd(&["scan", "--format", "json", &r.tree()]).output().unwrap();
    let e = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(e.contains("OPERATIONAL FAILURE"), "{e}");
    assert_eq!(result(&report(o)), (1, "SUSPICIOUS"), "{e}");
    fs::remove_file(&reports).unwrap();
    // The state database is damaged: nothing is recorded.
    fs::write(r.0.join("var/lib/imvscan/db/state.sqlite"), b"").unwrap();
    let v = r.scan_stateful(&[]);
    assert_eq!((result(&v), &v.1["exit_code"], v.1["state_unavailable"].is_object()), ((1, "SUSPICIOUS"), &json!(1), true));
    r.w("tree/run.php", b"<?php echo 1;");
    assert_eq!(result(&r.scan_stateful(&[])), (4, "COMPLETE_NO_MATCH"), "without a finding it is a failure");
}

#[test]
fn padding_does_not_hide_code() {
    let r = Root::new("large");
    let space = vec![b' '; 5 << 20];
    r.w("tree/large.php", &[RUNS, &space[..]].concat());
    let v = r.scan(&[]);
    assert_eq!((result(&v), &v.1["php_analysis"]["incomplete_by_limit"]["input"]), ((1, "SUSPICIOUS"), &json!(1)));
    // What comes after the limit is not known, so this is not "nothing found".
    r.w("tree/large.php", &[b"<?php ", &space[..], &RUNS[5..]].concat());
    let v = r.scan(&[]);
    assert_eq!((result(&v), &v.1["counts"]["files_suspicious"]), ((2, "INCOMPLETE"), &json!(0)));
    assert_eq!(v.1["files"][0]["reasons"], json!([{ "php_analysis_incomplete": "input" }]));
}

#[test]
fn an_interrupted_scan_keeps_its_findings() {
    if !cfg!(debug_assertions) {
        return; // The slow worker is a debug-build fault point.
    }
    let r = Root::compiled("stop");
    for i in 0..500 {
        r.w(&format!("tree/{i}.php"), RUNS);
    }
    let mut c = r.cmd(&["scan", "--workers", "1", &r.tree()]);
    let child = c.env("IMVSCAN_FAULT", "delay:worker").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    assert!(Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap().success());
    let v = report(child.wait_with_output().unwrap());
    let p = &v.1["php_analysis"];
    assert_eq!((result(&v), p["complete"].as_bool(), v.1["complete"].as_bool()), ((1, "SUSPICIOUS"), Some(false), Some(false)));
    let n = p["files_analysed"].as_u64().unwrap();
    assert!((1..500).contains(&n), "{p:#}");
    let row = &r.json(&["report", "list", "--json"])["scans"][0];
    assert_eq!((&row["status"], &row["result"], &row["files_suspicious"]), (&json!("interrupted"), &json!("SUSPICIOUS"), &json!(n)));
    // The next scan starts over and reaches every file.
    let v = r.scan_stateful(&[]);
    assert_eq!((result(&v), &v.1["counts"]["files_suspicious"]), ((1, "SUSPICIOUS"), &json!(500)));
}

#[test]
fn history_statistics_health_and_metrics_name_suspicious_scans() {
    let r = Root::compiled("history");
    r.w("tree/run.php", RUNS);
    r.scan_stateful(&[]);
    let row = r.json(&["report", "list", "--json"])["scans"][0].clone();
    assert_eq!(
        (&row["result"], &row["exit_code"], &row["files_suspicious"], &row["files_detected"]),
        (&json!("SUSPICIOUS"), &json!(1), &json!(1), &json!(0))
    );
    let stats = r.json(&["stats", "--json"]);
    let s = &stats["security_results"];
    assert_eq!(
        (&s["clean"], &s["detected"], &s["suspicious"], &stats["files"]["suspicious"]),
        (&json!(0), &json!(0), &json!(1), &json!(1))
    );
    let m = r.text(&["metrics", "show"]);
    for want in [
        "imvscan_scans_completed_total{result=\"suspicious\"} 1",
        "imvscan_scans_completed_total{result=\"clean\"} 0",
        "imvscan_files_suspicious_total 1",
        "imvscan_last_scan_files_suspicious 1",
        "imvscan_last_scan_files_detected 0",
    ] {
        assert!(m.contains(want), "{want}: {m}");
    }
    let health = r.json(&["report", "health", "--json"]);
    let detail = |name: &str| {
        health["checks"].as_array().unwrap().iter().find(|c| c["check"] == name).unwrap()["detail"].as_str().unwrap().to_string()
    };
    assert!(detail("security_findings").contains("SUSPICIOUS code in 1 file(s)"), "{health:#}");
    assert!(detail("last_completed_scan").contains("SUSPICIOUS (no file incomplete)"), "{health:#}");
    assert_eq!(health["security_status"], "findings");
    assert!(r.text(&["status"]).contains("SUSPICIOUS — no rule matched"), "{}", r.text(&["status"]));
    // A record from before this number existed: unknown everywhere, never 0.
    r.db().execute("UPDATE scans SET files_suspicious = NULL", []).unwrap();
    assert!(r.json(&["report", "list", "--json"])["scans"][0]["files_suspicious"].is_null());
    assert!(r.json(&["stats", "--json"])["files"]["suspicious"].is_null());
}

#[test]
fn a_comparison_follows_a_file_from_one_kind_to_the_other() {
    let r = Root::compiled("compare");
    let hit = [RUNS, b"// ", MARK].concat();
    let compare = || r.json(&["report", "compare", "--json"])["comparison"]["changes"].clone();
    let n = |c: &Value, kinds: &[&str]| -> Vec<u64> {
        kinds.iter().map(|k| k.split('.').fold(c, |v, p| &v[p])["count"].as_u64().unwrap_or_else(|| panic!("{k}: {c:#}"))).collect()
    };
    const ALL: &[&str] = &[
        "new",
        "still_present",
        "gone",
        "not_verified",
        "now_suspicious",
        "suspicious.new",
        "suspicious.still_present",
        "suspicious.gone",
        "suspicious.not_verified",
        "suspicious.now_detected",
    ];
    r.w("tree/a.php", RUNS);
    r.w("tree/b.php", &hit);
    r.w("tree/c.php", RUNS);
    r.w("tree/d.php", RUNS);
    r.w("tree/e.php", RUNS);
    r.scan_stateful(&[]);
    r.w("tree/a.php", &hit); // suspicious -> detected
    r.w("tree/b.php", RUNS); // detected -> suspicious
    fs::remove_file(r.0.join("tree/c.php")).unwrap(); // gone
    r.w("tree/e.php", format!("<?php {}", "(".repeat(50_000)).as_bytes()); // not analysed to its end
    r.w("tree/f.php", RUNS); // new
    r.scan_stateful(&[]);
    let c = compare();
    assert_eq!(n(&c, ALL), [1, 0, 0, 0, 1, 1, 1, 1, 1, 1], "{c:#}");
    let text = r.text(&["report", "compare"]);
    for want in [
        "1 now only suspicious; suspicious: 1 new, 1 still present, 1 gone, 1 not verified, 1 now detected",
        "SUSPICIOUS, NEW (1)",
        "NOW ONLY SUSPICIOUS (1)",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert!(r.text(&["report", "html"]).contains("Suspicious before, now detected"));
    // The previous report is older than the analysis: nothing is claimed about suspicious files.
    let (id, path): (String, String) = r
        .db()
        .query_row("SELECT id, report_path FROM scans ORDER BY started_unix, id LIMIT 1", [], |x| Ok((x.get(0)?, x.get(1)?)))
        .unwrap();
    let mut old: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(old["scan_id"], id.as_str());
    old["counts"].as_object_mut().unwrap().remove("files_suspicious");
    fs::write(&path, old.to_string()).unwrap();
    assert!(compare()["suspicious"].is_null());
    assert!(r.text(&["report", "compare"]).contains("Suspicious files were not compared"), "{}", r.text(&["report", "compare"]));
}

/// Neither the extension nor the kind of text decides: documents and scripts that quote PHP code are no
/// finding, and a web shell in the same kind of file is one.
#[test]
fn quoted_code_is_no_finding_and_a_shell_in_the_same_kind_of_file_is() {
    let r = Root::new("quoted");
    r.w("tree/doc.rst", b"Example::\n\n  <?php\n  f();\n\nInstead of :php:`$_GET` / :php:`$_POST` / :php:`$_SERVER`.\n");
    let js = br#"write({ data: '<?php echo \"Hello\"; ?>' }); // a 5" screen
run({ code: `$_REQUEST['a'] = 'b'; f();` });
"#;
    r.w("tree/chunk.js", js);
    assert_eq!(result(&r.scan(&[])), (0, "COMPLETE_NO_MATCH"));
    r.w("tree/shell.rst", b"Example::\n\n<?php echo `$_GET[a]`;\n");
    r.w("tree/shell.js", &[b"var a = 1;\n<?php eval($_POST['a']); ?>\n", &js[..]].concat());
    r.w("tree/shell.png", b"\x89PNG\r\n\x1a\n\0\0\0\0\0\0<?php eval($_POST['a']);");
    let (c, v) = r.scan(&[]);
    assert_eq!((c, v["counts"]["files_suspicious"].as_u64()), (1, Some(3)), "{:#}", v["files"]);
}

/// KNOWN LIMITATION, documented in docs/operations/DETECTION_RULES.md: the analysis does not compare the conditions of
/// different `if` blocks and does not know a condition from outside the file, so it reports a flow that cannot happen.
/// The first two results record what it does today; a better analysis may change them, and then the documents too. The
/// third is the same flow without the obstacle: it must always be SUSPICIOUS.
#[test]
fn a_flow_that_a_condition_prevents_is_reported_like_a_real_one() {
    let excluded = b"<?php
$mode = current_mode();
$name = 'none';
if ($mode === 'read') {
    $name = $_POST['name'];
}
if ($mode !== 'read') {
    system('tool ' . $name);
}
";
    let outside = b"<?php
$name = $_POST['name'];
if ($set_by_another_file) {
    system('tool ' . $name);
}
";
    let real = b"<?php
$mode = current_mode();
$name = 'none';
if ($mode === 'read') {
    $name = $_POST['name'];
}
system('tool ' . $name);
";
    for (tag, code, line) in [("excluded", &excluded[..], 8), ("outside", outside, 4), ("real", real, 7)] {
        let r = Root::new(tag);
        r.w("tree/page.php", code);
        let v = r.scan(&[]);
        assert_eq!(result(&v), (1, "SUSPICIOUS"), "{tag}");
        let s = v.1["php_analysis"].to_string();
        assert!(s.contains("request_data_reaches_execution") && s.contains(&format!("\"line\":{line},")), "{tag}: {s}");
    }
}

/// Code that is kept out of sight: each way has a name and a number of its own, and the file or
/// archive that the code names is never opened.
#[test]
fn hidden_includes_are_counted_by_their_own_names() {
    let r = Root::new("includes");
    r.w("tree/zip.php", b"<?php\ninclude 'zip://a.zip#a.php';");
    r.w("tree/both.php", br#"<?php @include "\x7a\x69\x70\x3a\x2f\x2f\x61\x2e\x7a\x69\x70\x23\x61";"#);
    r.w("tree/encoded.php", b"<?php @include base64_decode('L25vd2hlcmUvYS5waHA=');");
    let (c, v) = r.scan(&[]);
    assert_eq!((c, v["result"].as_str(), v["counts"]["files_suspicious"].as_u64()), (1, Some("SUSPICIOUS"), Some(3)));
    let n = |v: &Value, k: &str| v["php_analysis"]["counts"][k].as_u64().unwrap();
    assert_eq!((n(&v, "zip_content_reaches_execution"), n(&v, "encoded_path_reaches_include")), (2, 2));
    for f in ["zip.php", "both.php", "encoded.php"] {
        fs::remove_file(r.0.join("tree").join(f)).unwrap();
    }
    r.w("tree/tool.php", b"<?php require 'phar://tool.phar/vendor/autoload.php';");
    r.w("tree/image.php", b"<?php include __DIR__ . '/images/a.png';");
    let (c, v) = r.scan(&[]);
    assert_eq!((c, v["result"].as_str(), v["counts"]["files_suspicious"].as_u64()), (0, Some("COMPLETE_NO_MATCH"), Some(0)));
    assert_eq!((n(&v, "phar_content_reaches_execution"), n(&v, "unusual_file_reaches_include")), (1, 1));
}

/// A rule file of this installation can quote the code it looks for.
#[test]
fn own_rule_files_are_not_suspicious_but_a_changed_copy_is() {
    let r = Root::new("own");
    let rule = b"/* <?php eval($_POST['a']); */\nrule Own_Test { strings: $a = \"own-rule-file-test\" condition: $a }\n";
    r.w("etc/imvscan/rules.d/own.yar", rule);
    let compile = || assert!(r.cmd(&["signatures", "compile"]).output().unwrap().status.success());
    compile();
    // The administrator's own rules do not count as such files, a provider's do.
    let manifest = r.0.join("var/lib/imvscan/signatures/generations/000001/manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    for s in m["sources"].as_array_mut().unwrap() {
        s["provider"] = "synth-test".into();
    }
    // A generation is stored read-only.
    fs::set_permissions(&manifest, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
    fs::write(&manifest, m.to_string()).unwrap();
    r.w("etc/imvscan/rules.d/own.yar", b"rule Other_Test { strings: $a = \"another-test\" condition: $a }\n");
    compile();
    r.w("tree/own.yar", rule);
    let v = r.scan_stateful(&[]);
    assert_eq!((result(&v), &v.1["counts"]["by_reason"]["own_rule_file"]), ((0, "COMPLETE_NO_MATCH"), &json!(1)));
    r.w("tree/own.yar", b"<?php eval($_POST['a']);");
    assert_eq!(result(&r.scan_stateful(&[])), (1, "SUSPICIOUS"));
}

/// Sixteen workers on the most demanding content add little to the memory of a scan.
#[test]
fn peak_memory_stays_small() {
    let r = Root::new("memory");
    let names: String = (0..4000).map(|i| format!("$a{i}=\"{}\\x61\";", "b".repeat(200))).collect();
    let arrays = format!("<?php $a = {}1{};", "[".repeat(90), "]".repeat(90)).repeat(4000);
    for i in 0..64 {
        r.w(&format!("tree/{i}.php"), format!("<?php {names}").as_bytes());
        r.w(&format!("tree/{i}.inc"), arrays.as_bytes());
    }
    let peak = |extra: &[&str]| {
        let (c, v) = r.scan(&[&["--workers", "16"], extra].concat());
        assert_eq!((c, v["counts"]["files_scanned"].as_u64()), (0, Some(128)));
        if let Some(p) = v.get("php_analysis") {
            assert_eq!(p["files_incomplete"], 0, "{:#}", p["incomplete_by_limit"]);
        }
        v["metrics"]["peak_rss_bytes"].as_u64().unwrap()
    };
    let (off, on) = (peak(&["--no-php-analysis"]), peak(&[]));
    eprintln!("peak memory: {} KiB without, {} KiB with the analysis", off / 1024, on / 1024);
    assert!(on < off + 16 * MEMORY_PER_WORKER, "{off} -> {on}");
}

/// The memory of the analysis counts against the administrator's budget, and a scan never drops it
/// silently to fit.
#[test]
fn a_memory_budget_that_is_too_small_refuses_the_scan_and_names_the_ways_out() {
    let r = Root::new("budget");
    r.w("tree/ok.php", b"<?php echo 1;");
    let compiled: Value = serde_json::from_str(&r.text(&["signatures", "compile"])).unwrap();
    let rules = compiled["load_peak_rss_bytes"].as_u64().unwrap().div_ceil(1 << 20);
    let budget = |mib: u64| {
        r.w("etc/imvscan/imvscan.toml", format!("[limits]\nmemory_budget_mib = {mib}\n[scan]\nworkers = 8\n").as_bytes());
    };
    let scan = |extra: &[&str]| r.cmd(&["scan", "--full"]).args(extra).arg(r.tree()).output().unwrap();
    let records = || r.text(&["report", "list"]);
    let memory = || {
        let v = r.json(&["doctor", "--json"]);
        v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "memory_budget").unwrap()["level"].as_str().unwrap().to_string()
    };
    // At the default limit of 8 MiB, without and with the analysis: 12 MiB for the results, and per worker the
    // file with its view and 1 MiB for its queue.
    let need = |php| imvscan::scanjob::memory_need(0, 8, 8 << 20, php) >> 20;
    let (files, more) = (need(false), need(true));
    assert_eq!((files, more), (12 + 8 * (2 * 8 + 1), files + 8 * MEMORY_PER_WORKER / (1 << 20)));
    budget(rules + more - 1);
    assert!(
        r.cmd(&["signatures", "activate", compiled["generation"].as_str().unwrap()]).status().unwrap().success(),
        "the rules alone fit"
    );
    assert_eq!(result(&report(scan(&["--no-php-analysis"]))), (0, "COMPLETE_NO_MATCH"), "accepted without the analysis");
    let before = records();
    let o = scan(&[]);
    let e = String::from_utf8_lossy(&o.stderr);
    assert_eq!((o.status.code(), o.stdout.len()), (Some(3), 0), "{e}");
    for want in [
        "8 worker(s)",
        "scan.max_body_size",
        "--no-php-analysis",
        "--workers",
        "--max-body-size",
        &format!("memory_budget_mib = {}", rules + more - 1),
    ] {
        assert!(e.contains(want), "{want}: {e}");
    }
    assert_eq!(records(), before, "a refused scan leaves no record");
    assert_eq!(memory(), "fail", "doctor says it before the scan does");
    assert_eq!(result(&report(scan(&["--workers", "4"]))), (0, "COMPLETE_NO_MATCH"), "fewer workers");
    assert_eq!(result(&report(scan(&["--max-body-size", "4194304"]))), (0, "COMPLETE_NO_MATCH"), "a smaller file limit");
    // Without a budget nothing is refused: doctor warns above the design target of 256 MiB, and an own budget ends the warning.
    let settings =
        |workers: u32, budget: &str| r.w("etc/imvscan/imvscan.toml", format!("[scan]\nworkers = {workers}\n{budget}").as_bytes());
    settings(32, "");
    assert_eq!(memory(), "warn");
    assert_eq!(result(&report(scan(&[]))), (0, "COMPLETE_NO_MATCH"), "a warning refuses nothing");
    settings(32, "[limits]\nmemory_budget_mib = 4096\n");
    assert_eq!(memory(), "ok");
    settings(1, "");
    assert_eq!(memory(), "info");
    budget(rules + files - 1);
    let e = String::from_utf8(scan(&["--no-php-analysis"]).stderr).unwrap();
    assert!(e.contains("scan.max_body_size") && !e.contains("PHP"), "the files count without the analysis too: {e}");
    budget(rules + more);
    let (code, v) = report(scan(&[]));
    assert_eq!((code, &v["php_analysis"]["complete"]), (0, &json!(true)), "a budget that is large enough");
    assert_eq!(memory(), "ok");
}

/// SEC-018: a budget is refused or kept, never accepted and exceeded, also with files as
/// large as the limit, with rules for both normalised views, YARA rules and the PHP analysis.
#[test]
fn a_memory_budget_is_refused_or_kept_with_large_files() {
    const MIB: usize = 1 << 20;
    let r = Root::new("budget-files");
    for (n, target) in [("text", 7), ("html", 3)] {
        r.w(&format!("etc/imvscan/rules.d/{n}.ndb"), format!("Test.{n}:{target}:*:6e65766572207468657265\n").as_bytes());
    }
    r.w("etc/imvscan/rules.d/y.yar", b"rule Never { strings: $a = \"never there either\" condition: $a }\n");
    // Growing sizes: every file needs a larger buffer than the one before.
    for i in 1..=4 {
        let line = format!("<p class=\"a\">text {i}</p> <?php echo {i}; ?>\n");
        r.w(&format!("tree/{i:02}.php"), line.repeat(i * 3 * MIB / line.len()).as_bytes());
    }
    let compiled: Value = serde_json::from_str(&r.text(&["signatures", "compile"])).unwrap();
    let rules = compiled["load_peak_rss_bytes"].as_u64().unwrap();
    let (workers, limit) = (2, 12 * MIB);
    let need = imvscan::scanjob::memory_need(rules, workers, limit, true).div_ceil(1 << 20);
    let scan = |budget: u64| {
        r.w("etc/imvscan/imvscan.toml", format!("[limits]\nmemory_budget_mib = {budget}\n").as_bytes());
        r.cmd(&["scan", "--full", "--workers", "2", "--max-body-size", &limit.to_string()]).arg(r.tree()).output().unwrap()
    };
    let o = scan(need - 1);
    let e = String::from_utf8_lossy(&o.stderr);
    assert_eq!((o.status.code(), o.stdout.len()), (Some(3), 0), "{e}");
    assert!(e.contains("limits.memory_budget_mib") && e.contains("scan.max_body_size"), "{e}");
    let (_, v) = report(scan(need));
    assert_eq!(v["counts"]["files_scanned"], 4);
    assert_eq!(v["counts"]["incomplete_by_reason"]["size_limit"], 0, "no file is left out to fit the budget");
    let peak = v["metrics"]["peak_rss_bytes"].as_u64().unwrap();
    eprintln!("peak {} MiB, budget {need} MiB, rules {} MiB", peak >> 20, rules >> 20);
    assert!(peak <= need << 20, "accepted with {need} MiB and used {} MiB", peak >> 20);
    assert!(peak > rules + limit as u64, "the test must hold large files: {} MiB", peak >> 20);
}
