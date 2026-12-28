// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Exact duplicates of logical and YARA rules are counted, and a cached result names the current rule file
// Implements: ADR-038, ADR-051, SEC-003, SEC-017
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test implementation with synthetic rules
// =============================================================================
//! Accounting of exact duplicates of logical (`.ldb`) and YARA rules, in one file, across files and
//! across providers; and the identity of a cached finding after its rule file was renamed.
//!
//! Synthetic rules and providers only.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        Root(PrivateDir::new(tag))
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
    fn raw(&self, args: &[&str]) -> (i32, String, String) {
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
        (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str], want: i32) -> Value {
        let (c, o, e) = self.raw(args);
        assert_eq!(c, want, "{args:?}: {o} {e}");
        serde_json::from_str(&o).unwrap_or_else(|x| panic!("{args:?}: {x}: {o}"))
    }
    fn compile(&self) -> Value {
        self.json(&["signatures", "compile"], 0)
    }
    fn scan(&self, extra: &[&str]) -> Value {
        let tree = self.s("tree");
        let mut a = vec!["scan", "--all", "--format", "json"];
        a.extend_from_slice(extra);
        a.push(&tree);
        self.json(&a, 1)
    }
    /// Import the files of incoming/ID as provider ID, a synthetic free one.
    fn provider(&self, id: &str, name: &str, rules: &str) {
        let def = format!(
            "[provider]\nid = \"{id}\"\nname = \"Synthetic\"\ncategory = \"community\"\nlicense_model = \"free\"\n\
             [acquisition]\nmethod = \"local-import\"\n[compatibility]\nformats = [\"ldb\", \"yara\", \"ndb\", \"ign2\"]\n\
             [policy]\nauthorization_required = false\nredistribution = false\nallow_local_compilation = true\n\
             [retention]\nexpiry_policy = \"none\"\n"
        );
        self.w(&format!("usr/share/imvscan/feeds/{id}.toml"), def);
        self.w(&format!("etc/imvscan/feeds.d/{id}.toml"), "[feed]\nenabled = true\n");
        self.w(&format!("incoming/{id}/{name}"), rules);
        self.json(&["feeds", "import", id, &self.s(&format!("incoming/{id}"))], 0);
    }
}

fn hex(s: &str) -> String {
    s.bytes().map(|x| format!("{x:02x}")).collect()
}

/// (received, active, duplicate, suppressed, unsupported, invalid)
fn numbers(g: &Value) -> [u64; 6] {
    ["rules_received", "rules_active", "rules_duplicate", "rules_suppressed", "rules_unsupported", "rules_invalid"]
        .map(|k| g[k].as_u64().unwrap_or_else(|| panic!("{k}: {g:#}")))
}

/// Rule files of one directory, counted.
fn coverage(tag: &str, files: &[(&str, &str)]) -> Value {
    let r = Root::new(tag);
    for (name, text) in files {
        r.w(&format!("rules/{name}"), text);
    }
    let v = r.json(&["rules", "coverage", &r.s("rules")], 0)["coverage"].take();
    assert_eq!(v["reconciled"], true, "{v:#}");
    v
}

fn count(tag: &str, format: &str, files: &[(&str, &str)]) -> [u64; 6] {
    numbers(&coverage(tag, files)["by_format"][format])
}

fn rule_ids(v: &Value) -> Vec<(String, String)> {
    let f = v["files"].as_array().unwrap().iter().flat_map(|f| f["findings"].as_array().cloned().unwrap_or_default());
    let mut ids: Vec<_> = f.map(|x| (x["provider"].as_str().unwrap().into(), x["rule_id"].as_str().unwrap().into())).collect();
    ids.sort();
    ids
}

// ---------------------------------------------------------------------------------------------
// Logical rules
// ---------------------------------------------------------------------------------------------

fn ldb(name: &str, desc: &str, expr: &str, subs: &[&str]) -> String {
    let subs: Vec<String> = subs.iter().map(|s| s.split_once("::").map_or(hex(s), |(s, m)| format!("{}::{m}", hex(s)))).collect();
    format!("{name};{desc};{expr};{}\n", subs.join(";"))
}

#[test]
fn copies_of_a_logical_rule_are_counted_in_one_file_across_files_and_across_providers() {
    let r = Root::new("ldb-dup");
    let one = ldb("Same", "Target:0", "0&1", &["alpha", "bravo"]);
    r.provider("synth-a", "a.ldb", &(one.clone() + &one + &ldb("Renamed", "Target:0", "0&1", &["alpha", "bravo"])));
    r.provider("synth-b", "b.ldb", &one);
    r.w("etc/imvscan/rules.d/own.ldb", ldb("Own", "Target:0", "0&1", &["alpha", "bravo"]));
    r.w("tree/x", "alpha bravo");
    let v = r.compile();
    assert_eq!(numbers(&v["by_format"]["ldb"]), [5, 5, 4, 0, 0, 0]);
    assert_eq!(numbers(&v["by_provider"]["synth-a"]), [3, 3, 2, 0, 0, 0]);
    assert_eq!(numbers(&v["by_provider"]["synth-b"]), [1, 1, 1, 0, 0, 0]);
    assert_eq!(numbers(&v["by_provider"]["local"]), [1, 1, 1, 0, 0, 0]);
    // Every copy still reports with its own name, file and provider.
    let ids = rule_ids(&r.scan(&[]));
    assert_eq!(ids.len(), 5, "{ids:?}");
    for (p, id) in [("synth-a", "a.ldb:1:Same"), ("synth-a", "a.ldb:2:Same"), ("synth-a", "a.ldb:3:Renamed"), ("synth-b", "b.ldb:1:Same")] {
        assert!(ids.contains(&(p.into(), id.into())), "{ids:?}");
    }
}

#[test]
fn logical_rules_that_differ_in_anything_that_matters_are_not_duplicates() {
    let two = ["alpha", "bravo"];
    let rules = [
        ldb("R", "Target:0", "0&1", &two),
        ldb("R", "Target:7", "0&1", &two),
        ldb("R", "Engine:81-255,Target:0", "0&1", &two),
        ldb("R", "Engine:90-255,Target:0", "0&1", &two),
        ldb("R", "Target:0,FileSize:1-100", "0&1", &two),
        ldb("R", "Target:0", "0|1", &two),
        ldb("R", "Target:0", "0>1", &two),
        ldb("R", "Target:0", "0>2", &two),
        ldb("R", "Target:0", "0&1", &["bravo", "alpha"]),
        ldb("R", "Target:0", "0&1", &["alpha::i", "bravo"]),
        ldb("R", "Target:0", "0&1", &["alpha", "bravo", "charlie"]),
        ldb("R", "Target:0", "0", &["alpha"]),
    ]
    .concat();
    let n = count("ldb-near", "ldb", &[("a.ldb", &rules)]);
    assert_eq!(n, [12, 12, 0, 0, 0, 0]);
    // A second file with the same twelve: every one is a copy, none is invalid.
    assert_eq!(count("ldb-near2", "ldb", &[("a.ldb", &rules), ("b.ldb", &rules)]), [24, 24, 12, 0, 0, 0]);
}

#[test]
fn a_copy_of_a_suppressed_or_rejected_logical_rule_is_not_a_duplicate() {
    let r = Root::new("ldb-supp");
    let one = ldb("Same", "Target:0", "0&1", &["alpha", "bravo"]);
    r.w("incoming/synth-a/a.ign2", "Same\n");
    r.provider("synth-a", "a.ldb", &one);
    r.provider("synth-b", "b.ldb", &(one.clone() + &one));
    let v = r.compile();
    assert_eq!(numbers(&v["by_provider"]["synth-a"]), [1, 0, 0, 1, 0, 0]);
    assert_eq!(numbers(&v["by_provider"]["synth-b"]), [2, 2, 1, 0, 0, 0], "the first copy of B repeats nothing active");
    let bad = ldb("Bad", "Target:1", "0", &["alpha"]);
    assert_eq!(count("ldb-rej", "ldb", &[("a.ldb", &(bad.clone() + &bad))]), [2, 0, 0, 0, 2, 0]);
}

// ---------------------------------------------------------------------------------------------
// YARA rules
// ---------------------------------------------------------------------------------------------

const Y: &str = r#"rule Alpha { meta: author = "Jane Example" strings: $a = "alpha-marker" nocase condition: $a }"#;

#[test]
fn copies_of_a_yara_rule_are_counted_across_files_and_across_providers() {
    let r = Root::new("yara-dup");
    let renamed = "/* another layout */\nrule Bravo : tag\n{\n  meta:\n    author = \"John Sample\"\n    x = 1\n  strings:\n    \
                   $a   =   \"alpha-marker\"   nocase // text\n  condition:\n    $a\n}\n";
    r.provider("synth-a", "a.yar", Y);
    r.provider("synth-b", "b.yar", renamed);
    r.w("tree/x", "ALPHA-marker");
    let v = r.compile();
    assert_eq!(numbers(&v["by_provider"]["synth-a"]), [1, 1, 0, 0, 0, 0]);
    assert_eq!(numbers(&v["by_provider"]["synth-b"]), [1, 1, 1, 0, 0, 0]);
    let v = r.scan(&[]);
    assert_eq!(rule_ids(&v), [("synth-a".into(), "a.yar:Alpha".into()), ("synth-b".into(), "b.yar:Bravo".into())]);
    let text = v.to_string();
    assert!(text.contains("Jane Example") && text.contains("John Sample"), "{text}");
}

#[test]
fn a_copy_of_a_yara_rule_in_the_same_file_is_a_duplicate_and_not_invalid() {
    let v = coverage("yara-same", &[("a.yar", &format!("{Y}\n{Y}\nrule Other {{ condition: filesize == 3 }}\n"))]);
    assert_eq!(numbers(&v["by_format"]["yara"]), [3, 3, 1, 0, 0, 0], "{v:#}");
    assert!(v["sources"][0].get("error").is_none_or(Value::is_null), "a copy is not an error: {v:#}");
    // Two on one line, and a copy with another author.
    let other = Y.replace("Jane Example", "John Sample");
    assert_eq!(count("yara-line", "yara", &[("a.yar", &format!("{Y} {other}\n"))]), [2, 2, 1, 0, 0, 0]);
}

#[test]
fn one_name_with_other_content_is_still_invalid_and_never_a_duplicate() {
    let other = Y.replace("alpha-marker", "bravo-marker");
    let v = coverage("yara-name", &[("a.yar", &format!("{Y}\n{other}\n{other}\n"))]);
    assert_eq!(numbers(&v["by_format"]["yara"]), [3, 1, 0, 0, 0, 2], "{v:#}");
    assert!(v["sources"][0]["error"].is_string(), "{v:#}");
    // Copies of a rule that cannot be compiled are what the rule itself is.
    let unknown = "import \"no_such_module\"\nrule U { condition: no_such_module.x }\n";
    let n = count("yara-mod", "yara", &[("a.yar", &format!("{unknown}{}", unknown.lines().nth(1).unwrap())), ("b.yar", Y)]);
    assert_eq!((n[0], n[1], n[2], n[4] + n[5]), (3, 1, 0, 2), "{n:?}");
}

#[test]
fn yara_rules_that_differ_in_anything_that_matters_are_not_duplicates() {
    let near = [
        Y.replace("nocase", "nocase wide"),
        Y.replace("nocase", ""),
        Y.replace("alpha-marker", "alpha marker"),
        Y.replace("condition: $a", "condition: $a and filesize < 10"),
        Y.replace("condition: $a", "condition: #a > 1"),
        Y.replace("rule", "private rule"),
        Y.replace("\"alpha-marker\" nocase", "/alpha-marker/ nocase"),
        Y.replace("\"alpha-marker\" nocase", "{ 61 6C 70 }"),
        Y.replace("\"alpha-marker\" nocase", "{ 61 6C ?? }"),
        // A comment inside a text, and braces and quotes inside a text and a regular expression.
        Y.replace("alpha-marker", "alpha // }"),
        Y.replace("alpha-marker", "alpha // } \\\""),
        Y.replace("\"alpha-marker\" nocase", "/al\\/pha[\\/}\"]{1,2}/ nocase"),
    ];
    let files: Vec<(String, &str)> =
        std::iter::once(Y).chain(near.iter().map(String::as_str)).enumerate().map(|(i, t)| (format!("f{i}.yar"), t)).collect();
    let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (n.as_str(), *t)).collect();
    assert_eq!(count("yara-near", "yara", &files), [13, 13, 0, 0, 0, 0]);
    // The same text in two layouts of a hex string is one rule.
    let hexs = [Y.replace("\"alpha-marker\" nocase", "{ 61 6C ?? }"), Y.replace("\"alpha-marker\" nocase", "{616c/* x */??}")];
    assert_eq!(count("yara-hex", "yara", &[("a.yar", &hexs[0]), ("b.yar", &hexs[1])]), [2, 2, 1, 0, 0, 0]);
}

#[test]
fn a_yara_rule_is_compared_together_with_the_rules_that_it_depends_on() {
    let main = "rule Main { condition: helper and filesize > 1 }\n";
    let helper = |s: &str| format!("private rule helper {{ strings: $a = \"{s}\" condition: $a }}\n");
    let (x, y) = (helper("one-text") + main, helper("two-text") + main);
    assert_eq!(count("yara-ref", "yara", &[("a.yar", &x), ("b.yar", &y)]), [4, 4, 0, 0, 0, 0], "one text, another meaning");
    assert_eq!(count("yara-ref2", "yara", &[("a.yar", &x), ("b.yar", &x)]), [4, 4, 2, 0, 0, 0]);
    // A global rule is a condition of every other rule in its file.
    let global = "global rule Small { condition: filesize < 100 }\n";
    assert_eq!(count("yara-glob", "yara", &[("a.yar", Y), ("b.yar", &format!("{global}{Y}"))]), [3, 3, 0, 0, 0, 0]);
}

#[test]
fn a_suppressed_yara_rule_and_its_copy_are_suppressed_and_repeat_nothing() {
    let r = Root::new("yara-supp");
    r.w("incoming/synth-a/a.ign2", "Alpha\n");
    r.provider("synth-a", "a.yar", &format!("{Y}\n{Y}\n"));
    r.provider("synth-b", "b.yar", Y);
    let v = r.compile();
    assert_eq!(numbers(&v["by_provider"]["synth-a"]), [2, 0, 0, 2, 0, 0]);
    assert_eq!(numbers(&v["by_provider"]["synth-b"]), [1, 1, 0, 0, 0, 0]);
}

// ---------------------------------------------------------------------------------------------
// A cached result and a renamed rule file
// ---------------------------------------------------------------------------------------------

#[test]
fn a_cached_result_names_the_rule_file_as_it_is_called_now() {
    let r = Root::new("rename");
    let files = [
        ("n", "ndb", format!("N:0:*:{}\n", hex("cached-ndb"))),
        ("l", "ldb", ldb("L", "Target:0", "0", &["cached-ldb"])),
        ("y", "yar", "rule Yy { strings: $a = \"cached-yara\" condition: $a }\n".into()),
        ("h", "hdb", "5d41402abc4b2a76b9719d911017c592:5:H\n".into()),
    ];
    for (stem, ext, text) in &files {
        r.w(&format!("etc/imvscan/rules.d/{stem}-old.{ext}"), text);
    }
    r.w("tree/x", "cached-ndb cached-ldb cached-yara");
    r.w("tree/h", "hello");
    r.compile();
    assert_eq!(rule_ids(&r.scan(&[])).len(), 4);
    let v = r.scan(&[]);
    assert_eq!(v["counts"]["files_cache_hit"], 2, "unchanged rules: results are reused");
    for (stem, ext, _) in &files {
        fs::rename(r.p(&format!("etc/imvscan/rules.d/{stem}-old.{ext}")), r.p(&format!("etc/imvscan/rules.d/{stem}-new.{ext}"))).unwrap();
    }
    r.compile();
    let (cached, full) = (r.scan(&[]), r.scan(&["--full"]));
    assert_eq!(rule_ids(&cached), rule_ids(&full));
    let ids = rule_ids(&cached);
    assert!(ids.len() == 4 && ids.iter().all(|(_, id)| id.contains("-new.")), "{ids:?}");
}

#[test]
fn two_rule_files_that_swap_their_names_are_not_mixed_up_by_the_cache() {
    let r = Root::new("swap");
    r.w("etc/imvscan/rules.d/a.ndb", format!("One:0:*:{}\n", hex("swap-one")));
    r.w("etc/imvscan/rules.d/b.ndb", format!("Two:0:*:{}\n", hex("swap-two")));
    r.w("tree/x", "swap-one");
    r.compile();
    assert_eq!(rule_ids(&r.scan(&[])), [("local".into(), "a.ndb:1:One".into())]);
    let d = r.p("etc/imvscan/rules.d");
    for (from, to) in [("a.ndb", "t"), ("b.ndb", "a.ndb"), ("t", "b.ndb")] {
        fs::rename(d.join(from), d.join(to)).unwrap();
    }
    r.compile();
    assert_eq!(rule_ids(&r.scan(&[])), [("local".into(), "b.ndb:1:One".into())]);
}
