// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: P3 CLI and documentation tests: generated-doc drift, schema validation of real outputs, completions, exit codes
// Implements: ADR-043, ADR-011
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test design, minimal schema validator and completion checks
// =============================================================================
//! P3 CLI and documentation: generated artifacts match the command tree (single CLI
//! authority, ADR-043), every JSON output validates against its schema in docs/schemas,
//! shell completions are syntactically valid and offer the right words, exit codes are
//! documented from one table. Portable mode, synthetic data only.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "support/cms_job.rs"]
mod cms_job;
#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn bin(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
        .env("IMVSCAN_TEST", "1")
        .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
        .args(args)
        .output()
        .unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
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
    fn w(&self, rel: &str, d: &[u8]) {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        // A reference that others can write is refused, whatever the umask of the test is.
        for d in p.ancestors().skip(1).take_while(|d| *d != self.p("")) {
            fs::set_permissions(d, PermissionsExt::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&p, PermissionsExt::from_mode(0o644)).unwrap();
    }
    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        if args.contains(&"--cms-reference") {
            let (code, v) = cms_job::run(&self.0, args).unwrap();
            return (code, v, String::new());
        }
        let mut a = vec!["--root", self.0.to_str().unwrap()];
        a.extend_from_slice(args);
        let (c, o, e) = bin(&a);
        (c, serde_json::from_str(&o).unwrap_or(Value::Null), e)
    }
}

// ---------------------------------------------------------------------------------------------
// Minimal JSON Schema validator: the subset the generated schemas use. An unsupported keyword
// is a test failure, so a schema can never be silently under-checked.
// ---------------------------------------------------------------------------------------------

const KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "x-imvscan-schema-version",
    "$defs",
    "$ref",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "const",
    "anyOf",
    "minimum",
];

fn check_keywords(s: &Value, at: &str) {
    let Some(o) = s.as_object() else { return };
    for (k, v) in o {
        assert!(KEYWORDS.contains(&k.as_str()), "{at}: unsupported schema keyword '{k}'");
        match k.as_str() {
            "properties" | "$defs" => v.as_object().unwrap().iter().for_each(|(n, x)| check_keywords(x, &format!("{at}/{k}/{n}"))),
            "items" | "additionalProperties" => check_keywords(v, &format!("{at}/{k}")),
            "anyOf" => v.as_array().unwrap().iter().for_each(|x| check_keywords(x, &format!("{at}/anyOf"))),
            _ => {}
        }
    }
}

fn validate(s: &Value, root: &Value, v: &Value, at: &str, errs: &mut Vec<String>) {
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        let name = r.strip_prefix("#/$defs/").expect("local $ref");
        let d = &root["$defs"][name];
        assert!(!d.is_null(), "unresolved $ref {r}");
        return validate(d, root, v, at, errs);
    }
    if let Some(c) = s.get("const")
        && v != c
    {
        errs.push(format!("{at}: expected const {c}, got {v}"));
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array)
        && !e.contains(v)
    {
        errs.push(format!("{at}: {v} not in enum {e:?}"));
    }
    if let Some(any) = s.get("anyOf").and_then(Value::as_array) {
        let ok = any.iter().any(|b| {
            let mut e = Vec::new();
            validate(b, root, v, at, &mut e);
            e.is_empty()
        });
        if !ok {
            errs.push(format!("{at}: matches no anyOf branch: {v}"));
        }
    }
    if let Some(t) = s.get("type").and_then(Value::as_str) {
        let ok = match t {
            "object" => v.is_object(),
            "array" => v.is_array(),
            "string" => v.is_string(),
            "boolean" => v.is_boolean(),
            "null" => v.is_null(),
            "number" => v.is_number(),
            "integer" => v.is_i64() || v.is_u64(),
            other => panic!("unsupported type {other}"),
        };
        if !ok {
            errs.push(format!("{at}: expected {t}, got {v}"));
            return;
        }
    }
    if let (Some(m), Some(x)) = (s.get("minimum").and_then(Value::as_f64), v.as_f64())
        && x < m
    {
        errs.push(format!("{at}: {x} < minimum {m}"));
    }
    if let Some(o) = v.as_object() {
        for r in s.get("required").and_then(Value::as_array).into_iter().flatten() {
            if !o.contains_key(r.as_str().unwrap()) {
                errs.push(format!("{at}: missing required property {r}"));
            }
        }
        let props = s.get("properties").and_then(Value::as_object);
        for (k, x) in o {
            match props.and_then(|p| p.get(k)) {
                Some(ps) => validate(ps, root, x, &format!("{at}.{k}"), errs),
                None => match s.get("additionalProperties") {
                    Some(Value::Bool(false)) => errs.push(format!("{at}: unexpected property '{k}'")),
                    Some(ap @ Value::Object(_)) => validate(ap, root, x, &format!("{at}.{k}"), errs),
                    _ => {}
                },
            }
        }
    }
    if let (Some(a), Some(items)) = (v.as_array(), s.get("items")) {
        for (i, x) in a.iter().enumerate() {
            validate(items, root, x, &format!("{at}[{i}]"), errs);
        }
    }
}

fn schema(name: &str) -> Value {
    let p = manifest_dir().join("docs/schemas").join(format!("{name}.schema.json"));
    serde_json::from_slice(&fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

fn errors(name: &str, v: &Value) -> Vec<String> {
    let s = schema(name);
    let mut e = Vec::new();
    validate(&s, &s, v, "$", &mut e);
    e
}

fn schema_names() -> BTreeSet<String> {
    fs::read_dir(manifest_dir().join("docs/schemas"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().trim_end_matches(".schema.json").to_string())
        .collect()
}

#[test]
fn schemas_are_wellformed_versioned_and_the_validator_rejects_bad_documents() {
    let names = schema_names();
    assert!(names.len() >= 30, "{names:?}");
    for n in &names {
        let s = schema(n);
        check_keywords(&s, n);
        assert_eq!(s["$schema"], "https://json-schema.org/draft/2020-12/schema", "{n}");
        let ver = s["x-imvscan-schema-version"].as_str().unwrap();
        assert_eq!(s["$id"], format!("urn:imvscan:schema:{n}:{ver}"), "{n}");
    }
    // Report-derived schemas carry the canonical report schema version.
    for n in ["scan-report", "report-latest", "report-coverage", "rules-coverage"] {
        assert_eq!(schema(n)["x-imvscan-schema-version"], imvscan::reporting::REPORT_SCHEMA_VERSION, "{n}");
    }
    // Negative checks: the validator must fail on each kind of violation.
    let ok = serde_json::json!({ "activated": "000001" });
    assert!(errors("signatures-activate", &ok).is_empty());
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "activated": 1 }),
        serde_json::json!({ "activated": "x", "extra": true }),
        serde_json::json!(["activated"]),
    ] {
        assert!(!errors("signatures-activate", &bad).is_empty(), "accepted {bad}");
    }
    assert!(!errors("signatures-verify", &serde_json::json!({ "generation": "1", "verified": false, "sources": 1 })).is_empty());
    assert!(!errors("db-info", &serde_json::json!({ "path": "/x", "exists": true, "supported_schema_version": 1 })).is_empty());
}

const SYNTH_DEF: &str = r#"
[provider]
id = "synth-test"
name = "Synthetic test provider"
category = "commercial"
license_model = "byol"
[acquisition]
method = "local-import"
[compatibility]
formats = ["ndb", "hdb", "ign2"]
[policy]
authorization_required = true
redistribution = false
allow_local_compilation = false
[retention]
expiry_policy = "provider-defined"
"#;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn every_json_output_validates_against_its_schema() {
    let r = Root::new("schemas");
    for e in fs::read_dir(manifest_dir().join("data/feeds")).unwrap() {
        let e = e.unwrap();
        r.w(&format!("usr/share/imvscan/feeds/{}", e.file_name().to_string_lossy()), &fs::read(e.path()).unwrap());
    }
    r.w("usr/share/imvscan/feeds/synth-test.toml", SYNTH_DEF.as_bytes());
    r.w(
        "etc/imvscan/feeds.d/synth-test.toml",
        b"[feed]\nenabled = true\n[authorization]\nstatus = \"evaluation\"\nreference = \"TEST-P3-1\"\nexpires = \"2099-12-31\"\nlocal_compilation = true\n",
    );
    r.w("incoming/synth.ndb", format!("P3.Synth.1:0:*:{}\n", hex(b"P3-SYNTH-MARKER")).as_bytes());
    r.w("etc/imvscan/rules.d/local.ndb", format!("P3.Local.1:0:*:{}\n", hex(b"P3-LOCAL-MARKER")).as_bytes());
    r.w("tree/clean.txt", b"clean");
    r.w("tree/a.bin", b"..P3-SYNTH-MARKER..");
    r.w("tree/b.bin", b"..P3-LOCAL-MARKER..");
    // Coverage dimensions in the schema: an unpacked container and a policy exclusion.
    r.w("tree/c.gz", b"\x1f\x8b\x08\x00compressed");
    std::os::unix::fs::symlink("clean.txt", r.p("tree/link")).unwrap();

    let mut seen = BTreeSet::new();
    let mut fails = Vec::new();
    let mut check = |name: &str, args: &[&str], want: &[i32]| -> Value {
        let (c, v, e) = r.run(args);
        assert!(want.contains(&c), "{args:?}: exit {c}: {e}");
        let errs = errors(name, &v);
        if !errs.is_empty() {
            fails.push(format!("{args:?} vs {name}: {errs:#?}"));
        }
        seen.insert(name.to_string());
        v
    };

    // Before any state exists.
    check("db-info", &["db", "info"], &[0]);
    check("version", &["version", "--json"], &[0]);
    check("license", &["license", "show"], &[0]);
    check("help", &["help", "--json"], &[0]);
    check("paths", &["paths"], &[0]);
    check("config-schema", &["config", "schema"], &[0]);
    check("config-validate", &["config", "validate"], &[0]);
    check("config-show", &["config", "show"], &[0]);
    let fl = check("feeds-list", &["feeds", "list"], &[0]);
    assert!(fl["providers"].as_array().unwrap().len() >= 8, "shipped + synthetic providers");
    check("feeds-import", &["feeds", "import", "synth-test", &r.s("incoming")], &[0]);
    check("feeds-status", &["feeds", "status", "--json"], &[0]);
    check("rules-coverage", &["rules", "coverage", &r.s("etc/imvscan/rules.d")], &[0]);
    check("signatures-compile", &["signatures", "compile"], &[0]);
    check("signatures-status", &["signatures", "status"], &[0]);
    check("signatures-history", &["signatures", "history"], &[0]);
    check("signatures-verify", &["signatures", "verify"], &[0]);

    let rep = check("scan-report", &["scan", "--all", &r.s("tree")], &[1]);
    assert_eq!(rep["result"], "DETECTED");
    assert_eq!(rep["counts"]["files_detected"], 2);
    let id = rep["scan_id"].as_str().unwrap().to_string();
    check("scan-report", &["report", "show", &id], &[0]);
    // A scan with a rule directory instead of an installation, with a time limit that is not reached.
    let rd = check("scan-report", &["scan", "--rules", &r.s("etc/imvscan/rules.d"), "--max-duration", "3600", &r.s("tree")], &[1]);
    assert_eq!((rd["options"]["mode"].as_str(), rd["resources"]["max_duration_s"].as_u64()), (Some("rules-dir"), Some(3600)), "{rd}");
    // The duplicate block: a confirmed group, a hardlink, an unresolved group.
    for (n, d) in [("d1", "same"), ("d2", "same"), ("u1", "unread"), ("u2", "unread")] {
        r.w(&format!("dups/{n}"), d.as_bytes());
    }
    fs::hard_link(r.p("dups/d1"), r.p("dups/d3")).unwrap();
    fs::set_permissions(r.p("dups/u1"), std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    for site in ["a", "b"] {
        r.w(&format!("obs/{site}/public_html/uploads/x.php"), b"<?php echo 1;");
    }
    let obs = check("scan-report", &["scan", "--observations", &r.s("obs")], &[0]);
    assert_eq!(
        (obs["observations"]["files_observed"].as_u64(), obs["observations"]["same_content"].as_array().unwrap().len()),
        (Some(2), 1)
    );
    // The comparison with a release: a used and an unneeded reference, every kind of list.
    for dir in ["cms/site", "release"] {
        r.w(&format!("{dir}/wp-includes/version.php"), b"<?php\n$wp_version = '1.0';\n");
        r.w(&format!("{dir}/index.php"), dir.as_bytes());
        r.w(&format!("{dir}/wp-admin/{}.php", dir.len()), b"x");
    }
    r.w("release/wp-admin/link.php", b"x");
    r.w("old/wp-includes/version.php", b"<?php\n$wp_version = '0.9';\n");
    r.w("old/index.php", b"x");
    r.w("old/wp-admin/a.php", b"x");
    std::os::unix::fs::symlink("8.php", r.p("cms/site/wp-admin/link.php")).unwrap();
    // Every kind of PHP file outside the comparison, and another language than that of the reference.
    r.w("cms/site/wp-includes/version.php", b"<?php\n$wp_version = '1.0';\n\n$wp_local_package = 'el';\n");
    for p in ["wp-config.php", "x/y.php", "wp-content/db.php", "wp-content/mu-plugins/m.php"] {
        r.w(&format!("cms/site/{p}"), b"<?php echo 1;");
    }
    std::os::unix::fs::symlink("index.php", r.p("cms/site/link.php")).unwrap();
    // Packages in every state, and an application without a reference.
    for (dir, code) in [("cms/site", "2"), ("release", "1")] {
        let header = b"<?php\n/* Plugin Name: P\nVersion: 1.0 */";
        r.w(&format!("{dir}/wp-content/plugins/same/p.php"), header);
        r.w(&format!("{dir}/wp-content/plugins/other/p.php"), header);
        r.w(&format!("{dir}/wp-content/plugins/other/{code}.php"), code.as_bytes());
    }
    r.w("cms/site/wp-content/plugins/own/p.php", b"<?php");
    r.w("cms/new/wp-includes/version.php", b"<?php\n$wp_version = '9.0';\n");
    let args = ["scan", "--cms-reference", &r.s("release"), "--cms-reference", &r.s("old"), &r.s("cms")];
    let cms = check("scan-report", &args, &[0]);
    let a = &cms["cms_integrity"]["applications"][0];
    let p: Vec<_> = a["packages"]["listed"].as_array().unwrap().iter().map(|p| p["integrity"].as_str().unwrap()).collect();
    assert_eq!(p, ["MODIFIED", "UNVERIFIABLE", "VERIFIED"], "{a:#}");
    assert_eq!(cms["cms_integrity"]["applications"][1]["php_not_compared"]["few_typical_files"], true);
    let number = |a: &serde_json::Value, keys: &[&str]| keys.iter().map(|k| a[*k].as_array().unwrap().len()).collect::<Vec<_>>();
    assert_eq!(number(a, &["modified", "missing", "unexpected", "unverifiable"]), [2, 1, 1, 1], "{a:#}");
    let lists = ["web_root", "wp_content", "must_use_plugins", "directories"];
    assert_eq!(number(&a["unassigned_php"], &lists), [2, 1, 1, 1], "{a:#}");
    assert!(a["probable_cause"].is_string() && a["language"] == "el", "{a:#}");
    // The store with a list of names. The command refuses a store of the owner of the site, and a test has only
    // one owner, so the block comes from the library.
    r.w("store/names/plugins.txt", b"# publisher: wordpress.org\n# kind: plugins\n# date: 2020-01-01\n# names: 1\nsame\n");
    r.w("store/plugins/own/1.0/own.php", b"<?php\n/* Plugin Name: O\nVersion: 1.0 */");
    r.w("cms/site/wp-content/plugins/own/p.php", b"<?php\n/* Plugin Name: O\nVersion: 1.0 */");
    assert!(std::process::Command::new("chmod").args(["-R", "go-w", &r.s("store")]).status().unwrap().success());
    let tree = [r.p("cms")];
    let no_rules = imvscan::signatures::load_dir(&r.p("etc/imvscan/rules.d")).unwrap();
    let entries: Vec<_> = imvscan::engine::scan(&tree, &no_rules, &imvscan::engine::ScanOptions::default())
        .iter()
        .map(imvscan::model::FileEntry::of)
        .collect();
    let job = imvscan::governor::JobBudget::manual(&imvscan::config::Config::default(), imvscan::platform::CancelToken::new());
    let options = imvscan::intel::cms::Options { store: Some(r.p("store")), same_owner: true, ..Default::default() };
    let mut with_store = cms.clone();
    with_store["cms_integrity"] =
        serde_json::to_value(imvscan::intel::cms::check(&entries, &tree, &options, std::time::SystemTime::now(), &job, false)).unwrap();
    assert_eq!(errors("scan-report", &with_store), Vec::<String>::new());
    let block = &with_store["cms_integrity"];
    let own = block["applications"].as_array().unwrap().iter().flat_map(|a| a["packages"]["listed"].as_array().unwrap());
    let own: Vec<_> = own.filter(|p| p["reference"]["source"] == "own_copy" && p["name_in_publisher_list"] == false).collect();
    assert_eq!((own.len(), block["publisher_names"][0]["old"].as_bool()), (1, Some(true)), "{block:#}");
    let dup = check("scan-report", &["scan", "--duplicates", &r.s("dups")], &[0, 2]);
    let n = |k: &str| dup["duplicates"][k].as_array().unwrap().len();
    assert_eq!((n("groups"), n("hardlinks")), (if rustix::process::geteuid().as_raw() != 0 { 1 } else { 2 }, 1), "{dup}");
    let made = check("scan-report", &["baseline", "create", "b", &r.s("dups"), "--format", "json"], &[0, 2]);
    assert_eq!(made["baseline_integrity"]["action"], "created", "{made}");
    // One difference of each kind.
    fs::write(r.p("dups/new.txt"), "new").unwrap();
    std::os::unix::fs::symlink("new.txt", r.p("dups/new-link")).unwrap();
    let first =
        fs::read_dir(r.p("dups")).unwrap().map(|e| e.unwrap().path()).filter(|p| p.is_file() && !p.ends_with("new.txt")).min().unwrap();
    fs::remove_file(&first).unwrap();
    fs::set_permissions(r.p("dups"), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let compared = check("scan-report", &["scan", "--baseline", "b", "--format", "json"], &[0, 2]);
    let n = |k: &str| compared["baseline_integrity"][k].as_u64().unwrap();
    assert!(n("modified") >= 1 && n("unexpected") == 2 && n("missing") == 1, "{}", compared["baseline_integrity"]);
    check("baseline-list", &["baseline", "list", "--json"], &[0]);
    check("baseline-show", &["baseline", "show", "b", "--json"], &[0]);
    check("baseline-delete", &["baseline", "delete", "b"], &[0]);
    // A second scan with an unreadable file: coverage reasons, cache use, INCOMPLETE accounting.
    fs::set_permissions(r.p("tree/clean.txt"), std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let rep2 = check("scan-report", &["scan", "--all", "--full", &r.s("tree")], &[1]);
    fs::set_permissions(r.p("tree/clean.txt"), std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    if rustix::process::geteuid().as_raw() != 0 {
        assert!(rep2["counts"]["files_incomplete"].as_u64().unwrap() >= 1, "{rep2}");
    }
    check("report-latest", &["report", "latest", "--json"], &[0]);
    // With a previous comparable scan, and without one.
    let cmp = check("report-compare", &["report", "compare", "--json"], &[0]);
    assert_eq!(cmp["comparison"]["changes"]["still_present"]["count"], 2, "{cmp}");
    let cmp = check("report-compare", &["report", "compare", &id, "--json"], &[0]);
    assert_eq!(cmp["comparison"]["baseline"], "NO_BASELINE", "{cmp}");
    check("report-list", &["report", "list", "--json"], &[0]);
    check("report-detections", &["report", "detections", "--json"], &[0]);
    let cov = check("report-coverage", &["report", "coverage", "--json"], &[0]);
    if rustix::process::geteuid().as_raw() != 0 {
        assert!(!cov["files"].as_array().unwrap().is_empty(), "{cov}");
    }
    check("report-coverage", &["report", "coverage", &id, "--json"], &[0]);
    check("report-performance", &["report", "performance", "--json"], &[0]);
    check("report-feeds", &["report", "feeds", "--json"], &[0]);
    check("report-health", &["report", "health", "--json"], &[0, 3]);
    check("stats", &["stats", "--json"], &[0]);
    check("status", &["status", "--json"], &[0]);
    check("doctor", &["doctor", "--json"], &[0, 3]);
    check("selftest", &["selftest", "--json"], &[0, 3]);
    check("db-info", &["db", "info"], &[0]);
    check("db-check", &["db", "check"], &[0]);
    check("db-migrate-plan", &["db", "migrate", "--plan"], &[0]);
    check("db-migrate", &["db", "migrate"], &[0]);
    check("metrics-json", &["metrics", "show", "--format", "json"], &[0]);
    check("metrics-publish", &["metrics", "publish"], &[0]);
    check("metrics-validate", &["metrics", "validate"], &[0]);
    let g2 = check("signatures-compile", &["signatures", "compile", "--no-activate"], &[0]);
    check("signatures-activate", &["signatures", "activate", g2["generation"].as_str().unwrap()], &[0]);
    check("signatures-rollback", &["signatures", "rollback"], &[0]);
    // Invalid configuration: the error branch of config validate.
    r.w("etc/imvscan/imvscan.toml", b"schema_version = 1\n[scan]\nworkers = 0\n");
    let bad = check("config-validate", &["config", "validate"], &[3]);
    assert_eq!(bad["valid"], false);

    assert!(fails.is_empty(), "schema violations:\n{}", fails.join("\n"));
    let missing: Vec<_> = schema_names().difference(&seen).cloned().collect();
    assert!(missing.is_empty(), "schemas not exercised by a real output: {missing:?}");
}

#[test]
fn generated_docs_match_the_command_tree() {
    // Same comparison as `make docs-check`, so `cargo test` alone also catches drift.
    let (c, list, e) = bin(&["__generate", "--list"]);
    assert_eq!(c, 0, "{e}");
    let listed: BTreeSet<String> = list.lines().map(String::from).collect();
    let mut on_disk = BTreeSet::new();
    for d in ["man", "completions", "reference", "schemas"] {
        for e in fs::read_dir(manifest_dir().join("docs").join(d)).unwrap() {
            let name = format!("{d}/{}", e.unwrap().file_name().to_string_lossy());
            // Those of the updater come from that program and are compared by its own test.
            if !name.starts_with("man/imvscan-update") {
                on_disk.insert(name);
            }
        }
    }
    assert_eq!(listed, on_disk, "generated set differs from docs/ (run make docs)");
    for rel in &listed {
        let (c, out, e) = bin(&["__generate", rel]);
        assert_eq!(c, 0, "{rel}: {e}");
        let file = fs::read_to_string(manifest_dir().join("docs").join(rel)).unwrap();
        assert!(file == out, "docs/{rel} is stale (run make docs)");
    }
    // One man page per visible command path, none for the hidden generator.
    let (_, tree, _) = bin(&["help", "--json"]);
    let tree: Value = serde_json::from_str(&tree).unwrap();
    fn paths(n: &Value, out: &mut Vec<String>) {
        for s in n["subcommands"].as_array().into_iter().flatten() {
            out.push(s["path"].as_str().unwrap().to_string());
            paths(s, out);
        }
    }
    let mut ps = Vec::new();
    paths(&tree["tree"], &mut ps);
    assert!(ps.len() > 40);
    for p in &ps {
        assert!(listed.contains(&format!("man/imvscan-{}.1", p.replace(' ', "-"))), "no man page for {p}");
    }
    assert!(!ps.iter().any(|p| p.starts_with("__")), "hidden generator leaked into help --json");
    assert!(!list.contains("__generate"));
    for f in ["completions/imvscan.bash", "completions/_imvscan", "completions/imvscan.fish"] {
        let s = fs::read_to_string(manifest_dir().join("docs").join(f)).unwrap();
        assert!(!s.contains("__generate"), "{f} exposes the hidden generator");
    }
    let cli = fs::read_to_string(manifest_dir().join("docs/reference/cli.md")).unwrap();
    assert!(!cli.contains("## imvscan __generate") && !cli.contains("[`imvscan __generate"), "cli.md documents the hidden generator");
    // `completion <shell>` prints exactly the committed scripts.
    for (sh, f) in [("bash", "imvscan.bash"), ("zsh", "_imvscan"), ("fish", "imvscan.fish")] {
        let (c, out, _) = bin(&["completion", sh]);
        assert_eq!(c, 0);
        assert_eq!(out, fs::read_to_string(manifest_dir().join("docs/completions").join(f)).unwrap(), "{sh}");
    }
}

#[test]
fn reference_docs_cover_status_registry_config_and_exit_codes() {
    let read = |f: &str| fs::read_to_string(manifest_dir().join("docs/reference").join(f)).unwrap();
    let cli = read("cli.md");
    for (path, status) in [("report show", "implemented"), ("doctor", "partial"), ("license show", "partial"), ("update", "planned")] {
        let row = cli.lines().find(|l| l.contains(&format!("imvscan {path}`")) && l.starts_with('|')).unwrap_or_else(|| panic!("{path}"));
        assert!(row.contains(&format!("| {status} |")), "{row}");
    }
    let metrics = read("metrics.md");
    for d in imvscan::metrics::REGISTRY {
        assert!(metrics.contains(&format!("| `{}` |", d.name)), "{} missing", d.name);
    }
    let config = read("config.md");
    for k in imvscan::config::schema()["keys"].as_array().unwrap() {
        assert!(config.contains(&format!("| `{}` |", k["key"].as_str().unwrap())));
    }
    let exits = read("exit-codes.md");
    use imvscan::reporting::*;
    let codes: Vec<i32> = EXIT_CODES.iter().map(|(c, _, _)| *c).collect();
    assert_eq!(codes, [EXIT_COMPLETE_NO_MATCH, EXIT_REVIEW, EXIT_INCOMPLETE, EXIT_CONFIG, EXIT_INTERNAL, EXIT_CHANGED]);
    for (c, n, _) in EXIT_CODES {
        assert!(exits.contains(&format!("| {c} | `{n}` |")));
    }
}

#[test]
fn usage_errors_exit_3_not_the_incomplete_code() {
    let (c, _, e) = bin(&["scan", "--no-such-option"]);
    assert_eq!(c, imvscan::reporting::EXIT_CONFIG, "{e}");
    let (c, _, _) = bin(&["no-such-command"]);
    assert_eq!(c, imvscan::reporting::EXIT_CONFIG);
    let (c, out, _) = bin(&["--help"]);
    assert_eq!(c, 0);
    assert!(out.contains("report-only") && !out.contains("__generate"));
    assert_eq!(bin(&["--version"]).0, 0);
    assert_eq!(bin(&["__generate", "no/such/artifact"]).0, imvscan::reporting::EXIT_CONFIG);
}

/// Bash: syntax check plus functional completion (source the script, simulate COMP_WORDS).
#[test]
fn bash_completion_is_valid_and_offers_the_command_tree() {
    let f = manifest_dir().join("docs/completions/imvscan.bash");
    let st = Command::new("bash").arg("-n").arg(&f).status().expect("bash is required");
    assert!(st.success(), "bash -n failed");
    let complete = |words: &[&str]| -> BTreeSet<String> {
        let script = r#"source "$1"; shift; COMP_WORDS=("$@"); COMP_CWORD=$(( $# - 1 )); COMP_LINE="$*"; COMP_POINT=${#COMP_LINE};
            _imvscan imvscan "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD-1]}"; printf '%s\n' "${COMPREPLY[@]}""#;
        let o = Command::new("bash").arg("-c").arg(script).arg("bash").arg(&f).args(words).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).split_whitespace().map(String::from).collect()
    };
    let top = complete(&["imvscan", ""]);
    for w in
        ["scan", "report", "stats", "status", "doctor", "config", "db", "metrics", "feeds", "signatures", "rules", "license", "completion"]
    {
        assert!(top.contains(w), "top level lacks {w}: {top:?}");
    }
    assert!(!top.iter().any(|w| w.starts_with("__")), "{top:?}");
    let rep = complete(&["imvscan", "report", ""]);
    for w in ["latest", "compare", "html", "list", "show", "detections", "coverage", "performance", "feeds", "health"] {
        assert!(rep.contains(w), "report lacks {w}: {rep:?}");
    }
    let sig = complete(&["imvscan", "signatures", ""]);
    for w in ["compile", "activate", "rollback", "verify", "status", "history"] {
        assert!(sig.contains(w), "signatures lacks {w}: {sig:?}");
    }
    let scan = complete(&["imvscan", "scan", "--f"]);
    assert_eq!(scan, ["--fail-on-change", "--format", "--full"].iter().map(|s| s.to_string()).collect(), "{scan:?}");
    let fmt = complete(&["imvscan", "metrics", "show", "--format", ""]);
    assert_eq!(fmt, ["json", "openmetrics", "prometheus"].iter().map(|s| s.to_string()).collect(), "{fmt:?}");
    let sh = complete(&["imvscan", "completion", ""]);
    assert!(sh.contains("bash") && sh.contains("zsh") && sh.contains("fish"), "{sh:?}");
}

fn have(tool: &str) -> bool {
    Command::new("sh").arg("-c").arg(format!("command -v {tool}")).output().map(|o| o.status.success()).unwrap_or(false)
}

/// Zsh and fish: static structure always; runtime syntax check only where the shell exists
/// (not installed on the build host: reported as skipped, never as passed).
#[test]
fn zsh_and_fish_completions_cover_the_command_tree() {
    let dir = manifest_dir().join("docs/completions");
    let zsh = fs::read_to_string(dir.join("_imvscan")).unwrap();
    let fish = fs::read_to_string(dir.join("imvscan.fish")).unwrap();
    assert!(zsh.starts_with("#compdef imvscan\n"));
    assert_eq!(zsh.matches('{').count(), zsh.matches('}').count(), "zsh braces unbalanced");
    assert!(fish.lines().filter(|l| l.starts_with("complete -c imvscan ")).count() > 100);
    let (_, tree, _) = bin(&["help", "--json"]);
    let tree: Value = serde_json::from_str(&tree).unwrap();
    fn walk(n: &Value, f: &mut dyn FnMut(&Value)) {
        for s in n["subcommands"].as_array().into_iter().flatten() {
            f(s);
            walk(s, f);
        }
    }
    let mut n = 0;
    walk(&tree["tree"], &mut |s| {
        let name = s["name"].as_str().unwrap();
        n += 1;
        assert!(zsh.contains(&format!("'{name}:")), "zsh lacks subcommand {name}");
        assert!(fish.contains(&format!("-a \"{name}\"")), "fish lacks subcommand {name}");
    });
    assert!(n > 40);
    for (sh, args) in [("zsh", vec!["-n"]), ("fish", vec!["--no-execute"])] {
        let f = dir.join(if sh == "zsh" { "_imvscan" } else { "imvscan.fish" });
        if have(sh) {
            assert!(Command::new(sh).args(&args).arg(&f).status().unwrap().success(), "{sh} syntax check failed");
            eprintln!("{sh}: runtime syntax check passed");
        } else {
            eprintln!("{sh}: not installed on this host; runtime validation skipped (static checks only)");
        }
    }
}

/// Man pages render with groff without warnings (where groff exists).
#[test]
fn man_pages_render_without_groff_warnings() {
    if !have("groff") {
        eprintln!("groff not installed: man rendering check skipped");
        return;
    }
    let dir = manifest_dir().join("docs/man");
    for e in fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let o = Command::new("groff").args(["-k", "-man", "-Tutf8", "-ww", "-z"]).arg(&p).output().unwrap();
        assert!(o.status.success() && o.stderr.is_empty(), "{}: {}", p.display(), String::from_utf8_lossy(&o.stderr));
    }
}
