// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Findings that are not malware: class from the provider definition, exit codes, rules for mail, cache, comparison, limits and output
// Implements: ADR-043, ADR-048, ADR-058
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests with an invented provider and invented rules
// =============================================================================
//! The provider, its files and every rule and marker here are invented.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};
use sha2::Digest as _;

#[path = "support/cms_job.rs"]
mod cms_job;
#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

/// Every file of the invented provider with its class.
const FILES: [(&str, &str, &str); 9] = [
    ("mal.ndb", "malware", "any"),
    ("pua.ndb", "pua", "any"),
    ("vuln.ndb", "vulnerability", "any"),
    ("both.ndb", "pua_or_vulnerability", "any"),
    ("spam.ndb", "spam", "mail"),
    ("phish.ndb", "phishing", "mail"),
    ("mal.hsb", "malware", "any"),
    ("pua.hsb", "pua", "any"),
    ("spam.hsb", "spam", "mail"),
];
const MAIL: &str = "Return-Path: <a@example.org>\nSubject: Hello\n\n";

struct Root(PrivateDir);
impl Root {
    /// The provider is switched on, and its definition names `files`.
    fn new(tag: &str, files: &[(&str, &str, &str)]) -> Self {
        let r = Root(PrivateDir::new(tag));
        r.define(files);
        r.select(&[]);
        r
    }
    fn define(&self, files: &[(&str, &str, &str)]) {
        let mut d = "[provider]\nid = \"demo\"\nname = \"Demo\"\ncategory = \"commercial\"\nlicense_model = \"byol\"\nurl = \"https://example.org\"\n\
                     [acquisition]\nmethod = \"local-import\"\nenabled = false\n\
                     [compatibility]\nformats = [\"ndb\", \"hsb\", \"yara\"]\n\
                     [policy]\nauthorization_required = true\nredistribution = false\nallow_local_compilation = false\n\
                     [retention]\nexpiry_policy = \"provider-defined\"\n"
            .to_string();
        for (file, category, applies_to) in files {
            d += &format!(
                "[[databases]]\nfile = \"{file}\"\ncategory = \"{category}\"\napplies_to = \"{applies_to}\"\ndefault = {}\nabout = \"x\"\n",
                *category != "spam"
            );
        }
        self.w("usr/share/imvscan/feeds/demo.toml", d);
    }
    /// The choice of the administrator; none: the default.
    fn select(&self, files: &[&str]) {
        let choice = if files.is_empty() { String::new() } else { format!("[databases]\nenabled = {files:?}\n") };
        let a = "status = \"authorized\"\nreference = \"TEST-0001\"\nlocal_compilation = true";
        self.w("etc/imvscan/feeds.d/demo.toml", format!("[feed]\nenabled = true\n[authorization]\n{a}\n{choice}"));
    }
    /// Import exactly these files and compile.
    fn rules(&self, files: &[(&str, String)]) {
        let _ = fs::remove_dir_all(self.p("in"));
        for (name, text) in files {
            self.w(&format!("in/{name}"), text);
        }
        self.json(&["feeds", "import", "demo", &self.s("in")], 0);
        self.json(&["signatures", "compile"], 0);
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn s(&self, rel: &str) -> String {
        self.p(rel).to_str().unwrap().to_string()
    }
    fn w(&self, rel: &str, d: impl AsRef<[u8]>) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn text(&self, args: &[&str], want: i32) -> String {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        let o = c
            .env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&*self.0)
            .args(args)
            .output()
            .unwrap();
        let (out, err) = (String::from_utf8(o.stdout).unwrap(), String::from_utf8_lossy(&o.stderr).to_string());
        assert_eq!(o.status.code(), Some(want), "{args:?}: {out} {err}");
        out
    }
    fn json(&self, args: &[&str], want: i32) -> Value {
        let o = self.text(args, want);
        serde_json::from_str(&o).unwrap_or_else(|x| panic!("{args:?}: {x}: {o}"))
    }
    fn scan(&self, path: &str, want: i32) -> Value {
        self.json(&["scan", "--format", "json", &self.s(path)], want)
    }
}

fn rule(name: &str, marker: &str) -> String {
    format!("{name}:0:*:{}\n", marker.bytes().map(|x| format!("{x:02x}")).collect::<String>())
}

fn hash(name: &str, content: &str) -> String {
    let d: String = sha2::Sha256::digest(content).iter().map(|b| format!("{b:02x}")).collect();
    format!("{d}:{}:{name}\n", content.len())
}

/// One rule per file: `mal.ndb` finds `mal-marker` and so on.
fn one_each() -> Vec<(&'static str, String)> {
    ["mal", "pua", "vuln", "both", "spam", "phish", "unnamed"]
        .map(|n| (Box::leak(format!("{n}.ndb").into_boxed_str()) as &str, rule(&format!("Demo.{n}"), &format!("{n}-marker"))))
        .to_vec()
}

fn sorted(f: &Value, key: &str) -> Vec<String> {
    let mut v: Vec<String> = f[key].as_array().into_iter().flatten().map(|x| x["rule_name"].as_str().unwrap().to_string()).collect();
    v.sort();
    v
}

/// (result, detected files, files with other findings) of a scan of one file, and its two lists of rules.
type One = (String, u64, u64, Vec<String>, Vec<String>);
fn one(v: &Value) -> One {
    let (c, f) = (&v["counts"], &v["files"][0]);
    let n = |x: &Value| x.as_u64().unwrap();
    let r = v["result"].as_str().unwrap().to_string();
    (r, n(&c["files_detected"]), n(&c["other_findings"]["files"]), sorted(f, "findings"), sorted(f, "other_findings"))
}

fn is(result: &str, detected: u64, other: u64, malware: &[&str], others: &[&str]) -> One {
    let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect();
    (result.into(), detected, other, v(malware), v(others))
}

/// SI-CAT-2: only malware rules detect. A file or category that is not known counts as malware.
#[test]
fn only_malware_rules_change_the_result() {
    let r = Root::new("classes", &FILES);
    let all = ["mal.ndb", "pua.ndb", "vuln.ndb", "both.ndb", "spam.ndb", "phish.ndb", "unnamed.ndb"];
    r.select(&all);
    r.rules(&one_each());
    let clean = "COMPLETE_NO_MATCH";
    for (name, content, code, want) in [
        ("pua", "..pua-marker..".to_string(), 0, is(clean, 0, 1, &[], &["Demo.pua"])),
        ("vuln", "..vuln-marker..".into(), 0, is(clean, 0, 1, &[], &["Demo.vuln"])),
        ("both", "..both-marker..".into(), 0, is(clean, 0, 1, &[], &["Demo.both"])),
        ("spam", format!("{MAIL}spam-marker"), 0, is(clean, 0, 1, &[], &["Demo.spam"])),
        ("two", "mal-marker pua-marker".into(), 1, is("DETECTED", 1, 1, &["Demo.mal"], &["Demo.pua"])),
        ("unnamed", "..unnamed-marker..".into(), 1, is("DETECTED", 1, 0, &["Demo.unnamed"], &[])),
        ("phish", "..phish-marker..".into(), 1, is("DETECTED", 1, 0, &["Demo.phish"], &[])),
        ("php", "<?php eval($_POST['x']); // pua-marker".into(), 1, is("SUSPICIOUS", 0, 1, &[], &["Demo.pua"])),
    ] {
        r.w(&format!("{name}/f"), &content);
        assert_eq!(one(&r.scan(name, code)), want, "{name}");
    }
    let v = r.scan("vuln", 0);
    let f = &v["files"][0];
    assert_eq!((f["verdict"].as_str(), f["other_findings"][0]["class"].as_str()), (Some("NO_MATCH"), Some("vulnerability")));
    assert!(f["sha256"].is_string() && f["owner"].is_object(), "{f}");
    assert_eq!(v["counts"]["other_findings"]["by_class"]["vulnerability"], json!({ "files": 1, "findings": 1 }));
    assert_eq!(v["counts"]["other_findings"]["by_class"]["spam"], json!({ "files": 0, "findings": 0 }));
    let s = &v["summary"];
    assert_eq!((&s["files_to_review"], &s["files_other_findings"], &s["findings"]), (&json!(0), &json!(1), &json!(0)));
    assert_eq!(v["counts"]["detections_by_provider"], json!({}));
    // A finding for malware has no class: reports of detections are as before.
    assert!(r.scan("two", 1)["files"][0]["findings"][0].get("class").is_none());

    // An incomplete scan stays incomplete.
    r.w("pua/large", "x".repeat(5000));
    let v = r.json(&["scan", "--max-body-size", "1000", "--format", "json", &r.s("pua")], 2);
    assert_eq!((&v["result"], &v["counts"]["other_findings"]["files"]), (&json!("INCOMPLETE"), &json!(1)));
    let head = v["overview"]["headline"].as_str().unwrap();
    assert_eq!(
        head,
        "No malware match. 1 file with other findings, please review. 1 file was not fully checked. This does not mean that the files are harmless."
    );
}

/// With nothing but other findings the first line says so, everywhere.
#[test]
fn other_findings_are_said_first_and_listed_apart() {
    let r = Root::new("output", &FILES);
    r.rules(&one_each());
    r.w("t/a.txt", "pua-marker");
    r.w("t/b<b>.txt", "pua-marker vuln-marker");
    let first = "No malware match. 2 files with other findings, please review.";
    let text = r.text(&["scan", "--format", "human", &r.s("t")], 0);
    let page = r.text(&["report", "html"], 0);
    let latest = r.text(&["report", "latest"], 0);
    for t in [&text, &latest, &page] {
        assert!(t.lines().rfind(|l| l.contains("Result")).unwrap().contains(first), "{t}");
        assert!(!t.to_lowercase().contains("no rule matched"), "{t}");
        assert!(t.contains("2 files with other findings, not malware (possibly unwanted program: 2, vulnerable version: 1)"), "{t}");
    }
    let detections = r.text(&["report", "detections"], 0);
    for t in [&text, &detections] {
        assert!(t.contains("OTHER FINDINGS (2 files)") && t.contains("Status   : NO DETECTION"), "{t}");
        assert!(t.contains("Class    : possibly unwanted program") && !t.contains("DETECTED   :"), "{t}");
    }
    assert!(page.contains("<h2>Other findings (2)</h2>") && page.contains("<h2>Detected files (0)</h2>"), "{page}");
    assert!(page.contains("b&lt;b&gt;.txt") && page.contains("vulnerable version: "), "{page}");
    let v = r.json(&["report", "detections", "--json"], 0);
    assert_eq!((&v["files"], &v["files_other_findings"]), (&json!([]), &json!(2)));
    assert_eq!(v["other_files"].as_array().unwrap().len(), 2);
    assert_eq!(r.json(&["report", "latest", "--json"], 0)["counts"]["other_findings"]["findings"], 3);

    // With a detection next to it: both, each in its own section.
    r.w("t/c.txt", "mal-marker pua-marker");
    let text = r.text(&["scan", "--format", "human", &r.s("t")], 1);
    assert!(text.contains("Rules matched in 1 file.") && text.contains("OTHER FINDINGS (3 files)"), "{text}");
    assert!(text.contains("Status   : DETECTED (see the detected files)"), "{text}");
}

/// The EICAR test file and a match that is not malware are two facts about one file: both stay, and the exit code is 1.
#[test]
fn a_test_file_keeps_its_other_findings() {
    let r = Root::new("test-file", &FILES);
    let eicar = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat();
    r.w("t/a.com", &eicar);
    // A rule with EICAR in its name knows the same thing, whatever its class is.
    let named = rule("Demo.Eicar", "ANTIVIRUS-");
    r.rules(&[("pua.ndb", named.clone())]);
    assert_eq!(one(&r.scan("t", 1)), is("TEST_FILE", 0, 0, &[], &[]));
    r.rules(&[("pua.ndb", named + &rule("Demo.pua", "-TEST-FILE") + &rule("Demo.pua2", "pua-marker"))]);
    let v = r.scan("t", 1);
    assert_eq!(one(&v), is("TEST_FILE", 0, 1, &[], &["Demo.pua"]));
    let f = &v["files"][0];
    assert_eq!((f["verdict"].as_str(), sorted(&f["test_file"], "recognised_by")), (Some("TEST_FILE"), vec!["Demo.Eicar".to_string()]));
    let row = r.json(&["report", "list", "--json"], 0)["scans"][0].clone();
    assert_eq!((&row["files_test"], &row["files_other_findings"]), (&json!(1), &json!(1)));

    let text = r.text(&["scan", "--format", "human", &r.s("t")], 1);
    let first = "TEST FILE - EICAR: 1 test file found, harmless. No malware rule matched anything else. \
                 1 file with other findings, please review. The exit code is 1";
    assert!(text.lines().rfind(|l| l.contains("Result")).unwrap().contains(first), "{text}");
    let detections = r.text(&["report", "detections"], 0);
    let page = r.text(&["report", "html"], 0);
    for t in [&text, &detections] {
        assert!(t.contains("TEST FILE - EICAR : ") && t.contains("OTHER FINDINGS (1 file)"), "{t}");
        assert!(t.contains("Status   : TEST FILE - EICAR (harmless)"), "{t}");
    }
    assert!(page.contains("<h2>TEST FILE - EICAR (1)</h2>") && page.contains("<h2>Other findings (1)</h2>"), "{page}");
    let s = r.text(&["status"], 0);
    for want in ["Result", "Test files (EICAR)", "Other findings"] {
        assert!(s.lines().any(|l| l.trim_start().starts_with(want)), "{want}: {s}");
    }
    assert!(s.contains("no malware rule matched anything else; 1 file with other findings, please review"), "{s}");
    for t in [&text, &detections, &page, &s] {
        assert!(!t.to_lowercase().contains("no rule matched"), "{t}");
    }

    // One of the two in a file of its own, and a detection: the strongest gives the result.
    r.w("t/b.txt", "pua-marker");
    let v = r.scan("t", 1);
    assert_eq!(
        (&v["result"], &v["counts"]["other_findings"]["files"], &v["counts"]["files_test"]),
        (&json!("TEST_FILE"), &json!(2), &json!(1))
    );
    r.rules(&[("pua.ndb", rule("Demo.pua", "-TEST-FILE")), ("mal.ndb", rule("Demo.mal", "STANDARD"))]);
    r.w("u/a.com", &eicar);
    let v = r.scan("u", 1);
    assert_eq!(one(&v), is("DETECTED", 1, 1, &["Demo.mal"], &["Demo.pua"]));
    assert_eq!(v["counts"]["files_test"], 1);
}

/// Who reads only `status`, the list of scans, the health or the metrics learns of them too.
#[test]
fn the_record_of_a_scan_has_the_number() {
    let r = Root::new("record", &FILES);
    r.rules(&one_each());
    let row = || r.json(&["report", "list", "--json"], 0)["scans"][0].clone();
    let health = || {
        let v = r.json(&["report", "health", "--json"], 0);
        let c = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "other_findings").cloned();
        (v["security_status"].as_str().unwrap().to_string(), c)
    };
    r.w("t/n.txt", "nothing");
    r.scan("t", 0);
    assert_eq!((row()["files_other_findings"].clone(), health()), (json!(0), ("none".into(), None)));
    let s = r.text(&["status"], 0);
    assert!(s.contains("— no rule matched") && !s.contains("other findings"), "{s}");

    r.w("t/a.txt", "pua-marker");
    r.w("t/b.txt", "vuln-marker");
    r.scan("t", 0);
    assert_eq!(row()["files_other_findings"], 2);
    let s = r.text(&["status"], 0);
    assert!(s.contains("no malware match, 2 files with other findings, please review"), "{s}");
    assert_eq!(r.json(&["status", "--json"], 0)["last_completed_scan"]["files_other_findings"], 2);
    let (security, c) = health();
    let c = c.unwrap();
    assert_eq!((security.as_str(), c["level"].as_str()), ("none", Some("info")), "{c}");
    assert!(c["detail"].as_str().unwrap().contains("2 files with other findings, not malware"), "{c}");
    let t = r.text(&["report", "health"], 0);
    assert!(t.contains("no detections in the latest completed scan, but other findings") && !t.contains("no findings"), "{t}");
    let m = r.text(&["metrics", "show"], 0);
    assert!(m.contains("imvscan_files_other_findings_total 2\n") && m.contains("imvscan_last_scan_files_other_findings 2\n"), "{m}");

    // Next to a detection they are still named.
    r.w("t/c.txt", "mal-marker");
    r.scan("t", 1);
    let s = r.text(&["status"], 0);
    assert!(s.contains("DETECTED — at least one rule matched") && s.contains("; 2 files with other findings"), "{s}");
    assert!(r.text(&["metrics", "show"], 0).contains("imvscan_files_other_findings_total 4\n"));

    // A record from before this number existed: not known everywhere, never 0.
    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    db.execute("UPDATE scans SET files_other_findings = NULL", []).unwrap();
    assert!(row()["files_other_findings"].is_null());
    assert!(r.json(&["status", "--json"], 0)["last_completed_scan"]["files_other_findings"].is_null());
    let s = r.text(&["status"], 0);
    assert!(s.contains("other findings not known (older record)"), "{s}");
    assert!(health().1.is_none());
    assert!(!r.text(&["metrics", "show"], 0).contains("imvscan_last_scan_files_other_findings "), "no sample for an unknown number");
}

/// The CMS integrity lists a file of the release only if it is detected or suspicious. The report still has it under
/// other findings.
#[test]
fn the_cms_integrity_does_not_ask_to_review_other_findings() {
    let r = Root::new("cms", &FILES);
    r.rules(&one_each());
    for dir in ["site", "ref"] {
        for (path, content) in [
            ("index.php", "<?php // front"),
            ("wp-content/index.php", "<?php // Silence is golden."),
            ("wp-includes/version.php", "<?php\n$wp_version = '6.5.2';\n"),
            ("wp-admin/equal.php", "<?php // pua-marker"),
            ("wp-admin/detected.php", "<?php // mal-marker pua-marker"),
            ("wp-includes/differs.php", if dir == "ref" { "<?php // x" } else { "<?php // vuln-marker" }),
        ] {
            r.w(&format!("{dir}/{path}"), content);
        }
    }
    // A reference that others can write is refused, whatever the umask of the test is.
    assert!(Command::new("chmod").args(["-R", "go-w"]).arg(r.p("ref")).status().unwrap().success());
    let (code, v) = cms_job::run(&r.0, &["--cms-reference", &r.s("ref"), &r.s("site")]).unwrap();
    assert_eq!((code, &v["counts"]["files_detected"], &v["counts"]["other_findings"]["files"]), (1, &json!(1), &json!(3)));
    let a = &v["cms_integrity"]["applications"][0];
    let listed = |key: &str| {
        let l = a[key].as_array().into_iter().flatten();
        l.map(|f| (f["path"].as_str().unwrap().rsplit('/').next().unwrap(), f["detection"].as_str().unwrap())).collect::<Vec<_>>()
    };
    assert_eq!((listed("verified_to_review"), &a["verified_to_review_total"]), (vec![("detected.php", "DETECTED")], &json!(1)), "{a:#}");
    assert_eq!(listed("modified"), [("differs.php", "NO_DETECTION")], "{a:#}");

    let page = r.text(&["report", "html"], 0);
    let text = r.text(&["report", "detections"], 0);
    let part = page.split_once("<h2>Other findings (3)</h2>").expect(&page).1.split("<h2>").next().unwrap();
    let other = text.split_once("OTHER FINDINGS (3 files)").expect(&text).1;
    for name in ["equal.php", "detected.php", "differs.php"] {
        assert!(part.contains(name) && other.contains(name), "{name}: {part} {other}");
    }
}

/// INV-SR-05: what a file is, is decided by its content. Malware rules run everywhere, those for spam only in mail.
#[test]
fn the_content_decides_and_not_the_name() {
    let r = Root::new("content", &FILES);
    r.select(&["mal.ndb", "spam.ndb"]);
    r.rules(&one_each());
    let gif = "GIF89a\x01\x01";
    let php = "<?php echo 'mal-marker spam-marker';";
    let detected = is("DETECTED", 1, 0, &["Demo.mal"], &[]);
    for (name, content, want) in [
        ("photo.jpg", "<html><body>mal-marker spam-marker</body></html>".to_string(), detected.clone()),
        ("picture.gif", format!("{gif}{php}"), detected.clone()),
        ("message.eml", php.to_string(), detected.clone()),
        ("part", format!("{MAIL}{php}"), is("DETECTED", 1, 1, &["Demo.mal"], &["Demo.spam"])),
        ("index.php", format!("{MAIL}{php}"), is("DETECTED", 1, 1, &["Demo.mal"], &["Demo.spam"])),
    ] {
        r.w(&format!("{name}.d/{name}"), &content);
        assert_eq!(one(&r.scan(&format!("{name}.d"), 1)), want, "{name}");
    }
    // The rule for spam alone, on PHP code and on a web page: nothing at all is reported.
    for (name, content) in [("a.php", "<?php echo 'spam-marker';"), ("b.eml", "<html>Subject: spam-marker</html>")] {
        r.w(&format!("{name}.d/{name}"), content);
        let v = r.scan(&format!("{name}.d"), 0);
        assert_eq!((&v["files"], &v["counts"]["other_findings"]["files"]), (&json!([]), &json!(0)), "{name}");
        assert_eq!(v["overview"]["headline"], "No rule matched in the 1 file checked.");
    }
}

/// The same pattern and the same content hash in a malware and in a spam database: both keep their class, and the
/// malware match never depends on the other.
#[test]
fn a_shared_pattern_keeps_the_malware_match() {
    let web = "<html>shared-marker</html>";
    let mail = format!("{MAIL}shared-marker");
    let pair =
        |file: &'static str, spam: &'static str, text: &dyn Fn(&str) -> String| vec![(file, text("Demo.Mal")), (spam, text("Demo.Spam"))];
    let pattern = pair("mal.ndb", "spam.ndb", &|n| rule(n, "shared-marker"));
    let hashes = pair("mal.hsb", "spam.hsb", &|n| hash(n, web) + &hash(n, &mail));
    for (tag, rules) in [("pattern", pattern), ("hash", hashes)] {
        let r = Root::new(&format!("shared-{tag}"), &FILES);
        r.w("web/f", web);
        r.w("mail/f", &mail);
        let (malware, spam) = (rules[0].0, rules[1].0);
        let alone = is("DETECTED", 1, 0, &["Demo.Mal"], &[]);
        r.rules(&rules);
        assert_eq!((one(&r.scan("web", 1)), one(&r.scan("mail", 1))), (alone.clone(), alone.clone()), "{tag}: spam off");
        r.select(&[malware, spam]);
        r.json(&["signatures", "compile"], 0);
        let both = is("DETECTED", 1, 1, &["Demo.Mal"], &["Demo.Spam"]);
        assert_eq!((one(&r.scan("web", 1)), one(&r.scan("mail", 1))), (alone, both), "{tag}: spam on");
        r.select(&[spam]);
        r.json(&["signatures", "compile"], 0);
        assert_eq!(one(&r.scan("mail", 0)), is("COMPLETE_NO_MATCH", 0, 1, &[], &["Demo.Spam"]), "{tag}: spam alone");
        assert_eq!(r.scan("web", 0)["files"], json!([]), "{tag}: spam alone");
    }
}

/// SI-CAT-2: the provider's own word for a vulnerable version, in the name of a rule in a file for malware. Only the
/// whole word counts, and only for this provider.
#[test]
fn a_word_of_the_provider_in_a_rule_name_is_no_malware() {
    let r = Root::new("rule-names", &FILES);
    let file = "ordinary plugin with a known hole";
    r.w("web/a.php", file);
    for (marker, name) in [("m1", "Demo.App.Weak.1"), ("m2", "Demo.Weakness.1"), ("m3", "Demo.App.weak.1"), ("m4", "Own.App.Weak.1")] {
        r.w(&format!("{marker}/f"), format!("..{name}-marker.."));
    }
    let named = |n: &str| rule(n, &format!("{n}-marker"));
    r.w("etc/imvscan/rules.d/own.ndb", named("Own.App.Weak.1"));
    let rules = [
        ("mal.ndb", named("Demo.App.Weak.1") + &named("Demo.Weakness.1") + &named("Demo.App.weak.1")),
        ("mal.hsb", hash("Demo.App.Weak.2", file)),
    ];
    r.rules(&rules);
    // Without the word in the definition every one is malware.
    assert_eq!(one(&r.scan("web", 1)), is("DETECTED", 1, 0, &["Demo.App.Weak.2"], &[]));
    let path = r.p("usr/share/imvscan/feeds/demo.toml");
    let plain = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{plain}[[rule_names]]\npart = \"Weak\"\ncategory = \"vulnerability\"\n")).unwrap();
    r.json(&["signatures", "compile"], 0);
    let clean = "COMPLETE_NO_MATCH";
    let v = r.scan("web", 0);
    assert_eq!((one(&v), v["files"][0].get("cache")), (is(clean, 0, 1, &[], &["Demo.App.Weak.2"]), None), "not the stored result");
    assert_eq!(v["files"][0]["other_findings"][0]["class"], "vulnerability");
    assert_eq!(one(&r.scan("m1", 0)), is(clean, 0, 1, &[], &["Demo.App.Weak.1"]));
    assert_eq!(one(&r.scan("m2", 1)), is("DETECTED", 1, 0, &["Demo.Weakness.1"], &[]), "part of a word");
    assert_eq!(one(&r.scan("m3", 1)), is("DETECTED", 1, 0, &["Demo.App.weak.1"], &[]), "another word");
    assert_eq!(one(&r.scan("m4", 1)), is("DETECTED", 1, 0, &["Own.App.Weak.1"], &[]), "a rule of somebody else");
    // Malware in the same file is a detection as before.
    r.w("both/f", "..Demo.App.Weak.1-marker..Demo.Weakness.1-marker..");
    assert_eq!(one(&r.scan("both", 1)), is("DETECTED", 1, 1, &["Demo.Weakness.1"], &["Demo.App.Weak.1"]));

    // Included rules never have it, and it cannot say malware or spam.
    let names = |c: &str| format!("[[rule_names]]\npart = \"Weak\"\ncategory = \"{c}\"\n");
    for (text, why) in [
        (plain.replace("method = \"local-import\"", "method = \"bundled\"") + &names("vulnerability"), "not for included rules"),
        (plain.clone() + &names("spam"), "category"),
        (plain.clone() + &names("malware"), "category"),
    ] {
        fs::write(&path, text).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        let o = c.arg("--root").arg(&*r.0).args(["signatures", "compile"]).output().unwrap();
        let e = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(o.status.code() == Some(3) && e.contains(why), "{why}: {e}");
    }
}

/// The shipped definitions: only SecuriteInfo has such a word, and no provider of included rules.
#[test]
fn the_shipped_words_are_those_of_one_provider() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/feeds");
    let with: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| fs::read_to_string(p).unwrap().contains("[[rule_names]]"))
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(with, ["securiteinfo.toml"]);
}

/// A result from the cache has the classes of the rules of today.
#[test]
fn the_cache_keeps_the_class_and_forgets_it_when_it_changes() {
    let r = Root::new("cache", &FILES);
    let mail = format!("{MAIL}pua-marker");
    r.w("t/f", &mail);
    let pua = ("pua.ndb", rule("Demo.pua", "pua-marker"));
    // Digests of this size are asked for from the start, so that later only hashes are looked up.
    let other = "y".repeat(mail.len());
    r.rules(&[pua.clone(), ("mal.hsb", hash("Demo.None", &other))]);
    let only_pua = is("COMPLETE_NO_MATCH", 0, 1, &[], &["Demo.pua"]);
    assert_eq!(one(&r.scan("t", 0)), only_pua);
    let v = r.scan("t", 0);
    assert_eq!((one(&v), &v["files"][0]["cache"]), (only_pua, &json!("hit")));
    assert!(v["files"][0]["sha256"].is_string());

    r.rules(&[pua.clone(), ("mal.hsb", hash("Demo.None", &other)), ("pua.hsb", hash("Demo.hash", &mail))]);
    let v = r.scan("t", 0);
    assert_eq!(
        (one(&v), &v["files"][0]["cache"]),
        (is("COMPLETE_NO_MATCH", 0, 1, &[], &["Demo.hash", "Demo.pua"]), &json!("hash_reevaluated"))
    );
    let v = r.scan("t", 0);
    assert_eq!((one(&v), &v["files"][0]["cache"]), (is("COMPLETE_NO_MATCH", 0, 1, &[], &["Demo.hash", "Demo.pua"]), &json!("hit")));

    // Whether it is mail is not stored: the file is read.
    r.select(&["pua.ndb", "spam.hsb"]);
    r.rules(&[pua.clone(), ("spam.hsb", hash("Demo.spam", &mail))]);
    let v = r.scan("t", 0);
    assert_eq!((one(&v), v["files"][0].get("cache")), (is("COMPLETE_NO_MATCH", 0, 1, &[], &["Demo.pua", "Demo.spam"]), None));

    // The same rules with another class.
    r.select(&[]);
    r.rules(std::slice::from_ref(&pua));
    r.scan("t", 0);
    r.define(&[]);
    r.json(&["signatures", "compile"], 0);
    let v = r.scan("t", 1);
    assert_eq!((one(&v), v["files"][0].get("cache")), (is("DETECTED", 1, 0, &["Demo.pua"], &[]), None));
}

/// A detection that is another finding now is no removed malware.
#[test]
fn a_comparison_says_that_the_class_changed() {
    // Without names in the definition every match is a detection, as in 0.2.0.
    let r = Root::new("compare", &[]);
    let rules = [("mal.ndb", rule("Demo.mal", "mal-marker")), ("pua.ndb", rule("Demo.pua", "pua-marker"))];
    r.rules(&rules);
    for (name, text) in [("only-pua", "pua-marker"), ("two", "mal-marker pua-marker"), ("removed", "pua-marker"), ("cleaned", "mal-marker")]
    {
        r.w(&format!("t/{name}"), text);
    }
    let v = r.scan("t", 1);
    // A report of 0.2.0 does not have the number.
    let id = v["scan_id"].as_str().unwrap();
    let path = r.p(&format!("var/lib/imvscan/reports/{id}.json"));
    let mut old: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    old["counts"].as_object_mut().unwrap().remove("other_findings").unwrap();
    fs::write(&path, old.to_string()).unwrap();

    r.define(&FILES);
    r.rules(&rules);
    fs::remove_file(r.p("t/removed")).unwrap();
    r.w("t/cleaned", "now pua-marker");
    r.scan("t", 1);
    let c = r.json(&["report", "compare", "--json"], 0)["comparison"]["changes"].clone();
    let names = |x: &Value| -> Vec<String> {
        let v = x["files"].as_array().unwrap().iter();
        v.map(|f| f["path"].as_str().unwrap().rsplit('/').next().unwrap().to_string()).collect()
    };
    assert_eq!(names(&c["class_changed"]), ["only-pua"]);
    assert_eq!(names(&c["still_present"]), ["two"]);
    // Another rule than before: the malware is gone, and that is said.
    assert_eq!(names(&c["gone"]), ["cleaned", "removed"]);
    assert_eq!((names(&c["new"]), &c["other_findings"]), (vec![], &Value::Null));
    let text = r.text(&["report", "compare"], 0);
    assert!(
        text.contains("1 class changed") && text.contains("CLASS CHANGED (1)") && text.contains("it was not removed or cleaned"),
        "{text}"
    );
    assert!(text.contains("Other findings were not compared"), "{text}");
    assert!(r.text(&["report", "html"], 0).contains("<th>Class changed</th>"));

    // From now on both reports have the number.
    fs::remove_file(r.p("t/only-pua")).unwrap();
    r.w("t/added", "pua-marker");
    r.w("t/cleaned", "mal-marker");
    r.scan("t", 1);
    let c = r.json(&["report", "compare", "--json"], 0)["comparison"]["changes"].clone();
    let o = &c["other_findings"];
    assert_eq!(
        (names(&o["new"]), names(&o["still_present"]), names(&o["gone"])),
        (vec!["added".into()], vec!["two".into()], vec!["only-pua".into()])
    );
    assert_eq!((names(&o["now_detected"]), names(&c["new"])), (vec!["cleaned".to_string()], vec!["cleaned".to_string()]));
    assert_eq!((&c["class_changed"]["count"], &c["gone"]["count"]), (&json!(0), &json!(0)));
}

/// The bounded lists of text and HTML: many other findings never push out the malware rule.
#[test]
fn many_other_findings_never_hide_a_malware_match() {
    let r = Root::new("limit", &FILES);
    let many: String = (0..150).map(|i| rule(&format!("Demo.A{i:03}"), &format!("pua-{i:03}-"))).collect();
    r.rules(&[("pua.ndb", many), ("mal.ndb", rule("Demo.Z", "mal-marker"))]);
    r.w("t/f", (0..150).map(|i| format!("pua-{i:03}-")).collect::<String>() + "mal-marker");
    let v = r.scan("t", 1);
    assert_eq!((v["counts"]["findings"].as_u64(), v["counts"]["other_findings"]["findings"].as_u64()), (Some(1), Some(150)));
    let text = r.text(&["report", "detections"], 0);
    let (detected, other) = text.split_once("OTHER FINDINGS").unwrap();
    assert!(detected.contains("Demo.Z") && !detected.contains("Not shown") && !detected.contains("Demo.A"), "{detected}");
    assert!(other.contains("140 more rules") && !other.contains("Demo.Z"), "{other}");
    let page = r.text(&["report", "html"], 0);
    assert!(page.contains("Demo.Z") && page.contains("50 more not shown"), "{page}");
}

/// YARA rules take their class from their file too.
#[cfg(feature = "yara-engine")]
#[test]
fn a_yara_file_has_a_class() {
    let r = Root::new("yara", &[("apps.yara", "pua", "any")]);
    let y = |name: &str| format!("rule {name} {{ strings: $a = \"yara-marker\" condition: $a }}\n");
    r.rules(&[("apps.yara", y("DemoApp"))]);
    r.w("t/f", "yara-marker");
    assert_eq!(one(&r.scan("t", 0)), is("COMPLETE_NO_MATCH", 0, 1, &[], &["DemoApp"]));
    r.rules(&[("apps.yara", y("DemoApp")), ("more.yara", y("DemoBad"))]);
    assert_eq!(one(&r.scan("t", 1)), is("DETECTED", 1, 1, &["DemoBad"], &["DemoApp"]));
}

/// Without `--all` a result leaves the memory at once if the report does not name it, and a scan that ends without a
/// report keeps only detections. A file with other findings is counted and named in the first case, and not saved in the second.
#[test]
fn other_findings_stay_in_the_report_and_are_not_saved_as_detections() {
    let r = Root::new("streamed", &FILES);
    r.rules(&one_each());
    r.w("t/a.txt", "pua-marker");
    r.w("t/b.txt", "mal-marker pua-marker");
    r.w("t/c.txt", "text");
    for all in [&[][..], &["--all"]] {
        let t = r.s("t");
        let v = r.json(&[&["scan", "--format", "json"], all, &[t.as_str()]].concat(), 1);
        assert_eq!(v["counts"]["other_findings"]["files"], 2, "{all:?}");
        assert_eq!(v["files"].as_array().unwrap().iter().filter(|f| f["other_findings"].is_array()).count(), 2, "{all:?}");
        assert_eq!(v["counts"]["files_discovered"], 3);
    }
    let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
    c.env("IMVSCAN_TEST", "1").env("IMVSCAN_TEST_CLOCK_AHEAD", "3600").env("IMVSCAN_FAULT", "before_report").arg("--root").arg(&*r.0);
    assert_eq!(c.args(["scan", "--format", "json", &r.s("t")]).output().unwrap().status.code(), Some(4));
    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    let id: String = db.query_row("SELECT id FROM scans ORDER BY rowid DESC LIMIT 1", [], |x| x.get(0)).unwrap();
    let v = r.json(&["report", "detections", "--json", &id], 0);
    assert_eq!((v["files"].as_array().unwrap().len(), v["other_files"].as_array().unwrap().len()), (1, 1), "{v}");
    assert_eq!((v["files_detected"].as_u64(), &v["files_other_findings"]), (Some(1), &Value::Null), "how many there were is not known");
    assert!(r.text(&["report", "detections", &id], 0).contains("files that have only other findings are not saved"));
}
