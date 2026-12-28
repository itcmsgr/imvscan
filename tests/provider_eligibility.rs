// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Eligibility of signature providers at scan, activation and rollback: expired, disabled, revoked, deleted, permitted, stale; the clock; cached results
// Implements: ADR-037, ADR-041, ADR-048, AC-03
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test implementation with synthetic providers
// =============================================================================
//! Rules of a provider that may no longer be used are not used: not in a scan, not from the cache, not by
//! activation or rollback. All other rules still scan, the result says what is missing and is never clean.
//!
//! Synthetic providers and rules only. No provider data, no credentials.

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
    fn cmd(&self, args: &[&str], fault: Option<&str>) -> (i32, String, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&*self.0)
            .args(args);
        if let Some(f) = fault {
            c.env("IMVSCAN_FAULT", f);
        }
        let o = c.output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str], want: i32) -> Value {
        let (c, o, e) = self.cmd(args, None);
        assert_eq!(c, want, "{args:?}: {o} {e}");
        serde_json::from_str(&o).unwrap_or_else(|x| panic!("{args:?}: {x}: {o}"))
    }
    fn text(&self, args: &[&str], want: i32) -> String {
        let (c, o, e) = self.cmd(args, None);
        assert_eq!(c, want, "{args:?}: {o} {e}");
        o + &e
    }
    fn scan(&self, tree: &str, want: i32) -> Value {
        self.json(&["scan", "--all", "--format", "json", &self.s(tree)], want)
    }
    fn compile(&self) -> Value {
        self.json(&["signatures", "compile"], 0)
    }
    fn current(&self) -> String {
        self.json(&["signatures", "status"], 0)["current"].as_str().unwrap().to_string()
    }
    /// The administrator's record for the provider "paid".
    fn paid(&self, enabled: bool, authorization: &str) {
        self.w("etc/imvscan/feeds.d/paid.toml", format!("[feed]\nenabled = {enabled}\n[authorization]\n{authorization}\n"));
    }
    fn paid_until(&self, expires: &str) {
        self.paid(true, &licence(expires));
    }
    fn paid_policy(&self, retention: &str) {
        self.w("usr/share/imvscan/feeds/paid.toml", def("paid", "byol", true, retention));
    }
    /// Change the manifest of a generation (it is read-only).
    fn manifest(&self, id: &str, change: impl FnOnce(&mut Value)) {
        use std::os::unix::fs::PermissionsExt;
        let p = self.p(&format!("var/lib/imvscan/signatures/generations/{id}/manifest.json"));
        let mut m: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        change(&mut m);
        fs::set_permissions(p.parent().unwrap(), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
        fs::write(&p, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
    }
}

fn hex(s: &str) -> String {
    s.bytes().map(|x| format!("{x:02x}")).collect()
}

fn licence(expires: &str) -> String {
    format!("status = \"authorized\"\nreference = \"TEST-0001\"\nexpires = \"{expires}\"\nlocal_compilation = true")
}

fn def(id: &str, model: &str, authorization: bool, retention: &str) -> String {
    format!(
        "[provider]\nid = \"{id}\"\nname = \"Synthetic {id}\"\ncategory = \"community\"\nlicense_model = \"{model}\"\n\
         [acquisition]\nmethod = \"local-import\"\n[compatibility]\nformats = [\"ndb\", \"ign2\"]\n[policy]\n\
         authorization_required = {authorization}\nredistribution = false\nallow_local_compilation = {}\n[retention]\n{retention}\n",
        !authorization
    )
}

const FUTURE: &str = "2099-12-31";
const PAST: &str = "2020-01-01";

/// Generation 000001: a free provider, own rules and the paid provider; "shared" is in both providers.
/// The directories free, paid, own and shared hold one file for each kind of rule.
fn setup(tag: &str) -> Root {
    let r = Root::new(tag);
    let rule = |name: &str, text: &str| format!("{name}:0:*:{}\n", hex(text));
    r.w("usr/share/imvscan/feeds/free.toml", def("free", "free", false, "expiry_policy = \"none\""));
    r.w("etc/imvscan/feeds.d/free.toml", "[feed]\nenabled = true\n");
    r.paid_policy("expiry_policy = \"provider-defined\"");
    r.paid_until(FUTURE);
    r.w("incoming/free/free.ndb", rule("Free.Rule", "free-marker") + &rule("Free.Shared", "shared-marker"));
    r.w("incoming/paid/paid.ndb", rule("Paid.Rule", "paid-marker") + &rule("Paid.Shared", "shared-marker"));
    r.w("etc/imvscan/rules.d/own.ndb", rule("Own.Rule", "own-marker") + &rule("Own.Excluded", "excluded-marker"));
    r.w("etc/imvscan/rules.d/own.ign2", "Own.Excluded\n");
    for id in ["free", "paid"] {
        r.json(&["feeds", "import", id, &r.s(&format!("incoming/{id}"))], 0);
    }
    for t in ["free", "paid", "own", "shared", "excluded"] {
        r.w(&format!("{t}/x"), format!("..{t}-marker.."));
        r.w(&format!("all/{t}"), format!("..{t}-marker.."));
    }
    r.compile();
    r
}

fn rules(v: &Value) -> Vec<String> {
    let f = v["files"].as_array().unwrap().iter().flat_map(|f| f["findings"].as_array().cloned().unwrap_or_default());
    let mut ids: Vec<String> = f.map(|x| x["rule_name"].as_str().unwrap().into()).collect();
    ids.sort();
    ids
}

const ALL: [&str; 5] = ["Free.Rule", "Free.Shared", "Own.Rule", "Paid.Rule", "Paid.Shared"];
const WITHOUT_PAID: [&str; 3] = ["Free.Rule", "Free.Shared", "Own.Rule"];

/// The scan did not use "paid", said why, found everything else, and was not clean.
fn refused(r: &Root, state: &str, reason: &str) {
    let v = r.scan("all", 1);
    assert_eq!(rules(&v), WITHOUT_PAID, "{state}");
    let n = &v["signatures"]["not_used"];
    assert_eq!(n.as_array().unwrap().len(), 1, "{n:#}");
    assert_eq!((n[0]["provider"].as_str(), n[0]["state"].as_str()), (Some("paid"), Some(state)), "{n:#}");
    assert!(n[0]["reasons"].to_string().contains(reason), "{reason}: {n:#}");
    assert_eq!(n[0]["rules_not_used"], 2);
    assert!(v["signatures"]["providers"].as_array().unwrap().iter().all(|p| p["provider"] != "paid"), "{v:#}");
    // Nothing but the paid rule would match: the result is incomplete, never clean.
    let v = r.scan("paid", 2);
    assert_eq!((v["result"].as_str(), v["exit_code"].as_i64()), (Some("INCOMPLETE"), Some(2)));
    let (c, text, err) = r.cmd(&["scan", "--format", "human", &r.s("paid")], None);
    assert_eq!(c, 2);
    let report =
        [r.text(&["report", "latest"], 0), r.text(&["report", "html"], 0), r.text(&["doctor"], 3), r.text(&["report", "health"], 3)];
    let status = [r.text(&["status"], 0), r.text(&["signatures", "status"], 0), r.text(&["report", "feeds"], 0)];
    for t in [text, err].iter().chain(&report).chain(&status) {
        assert!(t.contains("paid") && t.contains(reason), "{reason}: {t}");
    }
    for t in &report {
        assert!(t.contains("imvscan signatures compile") || t.contains("feeds.d"), "no next command: {t}");
    }
    // Activation and rollback refuse it, and nothing changes.
    let before = r.current();
    let (c, _, e) = r.cmd(&["signatures", "activate", "000001"], None);
    assert!(c == 3 && e.contains("paid") && e.contains(reason), "{c} {e}");
    assert_eq!(r.current(), before);
}

/// A compile leaves the provider out, but as long as it is switched on it is missed. Switched off,
/// everything is regular again without it.
fn recompiled(r: &Root) {
    r.compile();
    assert_eq!(rules(&r.scan("all", 1)), WITHOUT_PAID);
    r.paid(false, &licence(FUTURE));
    r.compile();
    let v = r.scan("paid", 0);
    assert_eq!(v["signatures"]["not_used"], serde_json::json!([]));
    // Back to the generation that the first compile made, and no further: 000001 has its rules.
    assert_eq!(r.json(&["signatures", "rollback"], 0)["activated"], "000002");
    let before = r.current();
    let (c, _, e) = r.cmd(&["signatures", "rollback"], None);
    assert!(c == 3 && e.contains("paid"), "{c} {e}");
    assert_eq!(r.current(), before);
}

#[test]
fn a_provider_that_expires_after_the_compile_is_not_used_any_more() {
    let r = setup("expired");
    assert_eq!(rules(&r.scan("all", 1)), ALL);
    let ok = r.scan("excluded", 0);
    assert_eq!(ok["signatures"]["not_used"], serde_json::json!([]));
    r.paid_until(PAST);
    refused(&r, "expired", "authorization expired on 2020-01-01");
    assert_eq!(rules(&r.scan("shared", 1)), ["Free.Shared"], "the equal rule of the free provider stays");
    recompiled(&r);
}

/// The state of a provider says whether the last scan used its rules, not whether they were in the generation of that scan.
#[test]
fn the_state_of_a_provider_says_what_the_last_scan_used() {
    let r = setup("last-scan");
    let used = || r.json(&["feeds", "status", "paid", "--json"], 0)["providers"][0]["last_scan"]["used_these_rules"].clone();
    r.scan("excluded", 0);
    assert_eq!(used(), true);
    r.paid_until(PAST);
    r.scan("excluded", 2);
    assert_eq!(used(), false);
    // The new licence changes nothing about the scan that has ended.
    r.paid_until(FUTURE);
    assert_eq!(used(), false);
    let v = r.scan("excluded", 0);
    assert_eq!(used(), true);
    fs::remove_file(r.p(&format!("var/lib/imvscan/reports/{}.json", v["scan_id"].as_str().unwrap()))).unwrap();
    assert_eq!(used(), Value::Null, "without its report it is not known");
}

/// "In use" is about the next scan: rules in the active generation that it leaves out are not in use, and the view says why.
#[test]
fn a_provider_that_the_next_scan_leaves_out_is_not_shown_as_in_use() {
    let r = setup("in-use");
    let one = || r.json(&["feeds", "status", "paid", "--json"], 0)["providers"][0].clone();
    let active = |p: &Value| p["databases"].as_array().unwrap().iter().filter(|d| d["active"] == true).count();
    let text = || r.text(&["feeds", "status", "paid", "--format", "human"], 0).split_whitespace().collect::<Vec<_>>().join(" ");
    let in_use = || {
        let p = one();
        assert!(p["generation"] == "000001" && p["rules"]["active"].as_u64().unwrap() > 0 && active(&p) > 0, "{p:#}");
        assert!(text().contains("In use yes, generation 000001"), "{}", text());
    };
    in_use();
    for (enabled, expires, reason) in
        [(true, PAST, "authorization expired on 2020-01-01"), (false, FUTURE, "In use no: not enabled by administrator")]
    {
        r.paid(enabled, &licence(expires));
        assert_eq!(r.current(), "000001", "its rules are still in the active generation");
        let p = one();
        assert!(p["generation"].is_null() && p["rules"].is_null() && active(&p) == 0, "{p:#}");
        assert!(text().contains("In use no") && text().contains(reason), "{}", text());
        r.scan("excluded", 2);
    }
    r.paid_until(FUTURE);
    in_use();
}

#[test]
fn a_disabled_provider_is_not_used_any_more() {
    let r = setup("disabled");
    r.paid(false, &licence(FUTURE));
    refused(&r, "withdrawn_by_admin", "not enabled by administrator");
    recompiled(&r);
}

/// The real reason, once. A file that is there, and lacks something, still has every reason.
#[test]
fn a_removed_settings_file_is_named_as_the_only_reason() {
    let r = setup("no-settings");
    fs::remove_file(r.p("etc/imvscan/feeds.d/paid.toml")).unwrap();
    refused(&r, "withdrawn_by_admin", "there is no settings file");
    let reasons = |r: &Root| r.scan("paid", 2)["signatures"]["not_used"][0]["reasons"].as_array().unwrap().clone();
    let v = reasons(&r);
    assert!(v.len() == 1 && v[0].as_str().unwrap().ends_with("feeds.d/paid.toml"), "{v:?}");
    r.paid(false, "status = \"none\"");
    let v = reasons(&r);
    assert!(v.len() == 3 && v[0] == "not enabled by administrator", "{v:?}");
    fs::remove_file(r.p("etc/imvscan/feeds.d/paid.toml")).unwrap();
    r.compile();
    assert_eq!(r.scan("paid", 0)["signatures"]["not_used"], serde_json::json!([]));
}

#[test]
fn a_provider_without_authorization_is_not_used_any_more() {
    for (tag, authorization, state, reason) in [
        ("none", "status = \"none\"\nlocal_compilation = true\nreference = \"T\"".to_string(), "unauthorized", "authorization status"),
        ("revoked", licence(FUTURE).replace("authorized", "revoked"), "revoked", "authorization revoked"),
        ("evidence", licence(FUTURE).replace("TEST-0001", ""), "unauthorized", "no evidence reference"),
        ("compilation", licence(FUTURE).replace("true", "false"), "unauthorized", "local compilation not permitted"),
        // Compared as text, such a value would never expire.
        ("baddate", licence("never"), "unauthorized", "not a date"),
        ("baddate2", licence("31.12.2019"), "unauthorized", "not a date"),
    ] {
        let r = setup(tag);
        r.paid(true, &authorization);
        refused(&r, state, reason);
        recompiled(&r);
    }
}

#[test]
fn a_provider_that_is_not_known_or_whose_settings_cannot_be_read_is_not_used() {
    let r = setup("undefined");
    fs::remove_file(r.p("usr/share/imvscan/feeds/paid.toml")).unwrap();
    refused(&r, "withdrawn_by_admin", "no definition of this provider");
    let r = setup("unreadable");
    r.w("etc/imvscan/feeds.d/paid.toml", "[feed\nenabled = true\n");
    refused(&r, "settings_invalid", "paid.toml");
}

/// Settings without a definition concern only their own provider: it is left out and missed, everything else goes on,
/// and each way out that the messages name works.
#[test]
fn settings_without_a_definition_stop_no_other_provider() {
    let r = setup("gone");
    let file = r.s("etc/imvscan/feeds.d/paid.toml");
    let named = |args: &[&str], want: i32| {
        let t = r.text(args, want);
        assert!(t.contains(&file), "{args:?}: {t}");
        t
    };
    fs::remove_file(r.p("usr/share/imvscan/feeds/paid.toml")).unwrap();
    refused(&r, "withdrawn_by_admin", "no definition of this provider");
    let t = named(&["doctor"], 3);
    assert!(t.contains("imvscan-update disable paid") && t.contains("then run `imvscan signatures compile`"), "{t}");
    named(&["status"], 0);
    named(&["feeds", "list"], 0);
    named(&["feeds", "status", "paid"], 3);
    named(&["feeds", "import", "paid", &r.s("incoming/paid")], 3);
    // The other providers keep their place in the numbers.
    let v = r.json(&["status", "--json"], 0);
    let free = v["rules"]["providers"].as_array().unwrap().iter().find(|p| p["provider"] == "free").unwrap().clone();
    assert_eq!((free["source"].as_str(), free["received"].as_u64()), (Some("imported"), Some(2)), "{v:#}");

    // Import and compile go on for the others. The provider is still missed: never a clean result.
    r.json(&["feeds", "import", "free", &r.s("incoming/free")], 0);
    let v = r.compile();
    assert!(v["excluded_providers"].to_string().contains(&file), "{v:#}");
    let missed = |why: &str| {
        assert_eq!(rules(&r.scan("all", 1)), WITHOUT_PAID, "{why}");
        let v = r.scan("paid", 2);
        let n = &v["signatures"]["not_used"];
        assert_eq!(n.as_array().unwrap().len(), 1, "{why}: {n:#}");
        assert!(n[0]["provider"] == "paid" && n[0]["in_generation"] == false, "{why}: {n:#}");
        named(&["doctor"], 3);
        named(&["status"], 0);
    };
    missed("after a compile");
    // Settings that cannot be read do not say that the provider is off.
    r.w("etc/imvscan/feeds.d/paid.toml", "[feed\nenabled = false\n");
    r.compile();
    missed("unreadable settings");

    let regular = |why: &str| {
        assert_eq!(r.scan("paid", 0)["signatures"]["not_used"], serde_json::json!([]), "{why}");
        let (_, o, e) = r.cmd(&["doctor"], None);
        assert!(!(o.clone() + &e).contains(&file), "{why}: {o} {e}");
        r.compile();
    };
    r.paid(false, &licence(FUTURE));
    regular("switched off");
    r.paid_until(FUTURE);
    missed("on again");
    fs::remove_file(&file).unwrap();
    regular("settings deleted");
}

/// Before the first compile there is no generation to look at, and the provider is named all the same.
#[test]
fn settings_without_a_definition_are_named_before_the_first_compile() {
    let r = Root::new("gonefirst");
    r.w("etc/imvscan/feeds.d/ghost.toml", "[feed]\nenabled = true\n");
    for (args, want) in [(["doctor"], 3), (["status"], 0)] {
        let t = r.text(&args, want);
        assert!(t.contains("feeds.d/ghost.toml"), "{t}");
    }
    r.w("etc/imvscan/feeds.d/ghost.toml", "[feed]\nenabled = false\n");
    let (_, o, e) = r.cmd(&["doctor"], None);
    assert!(!(o.clone() + &e).contains("ghost"), "{o} {e}");
}

/// A definition or settings that are there and damaged are not the same as a missing definition: they are to be corrected.
#[test]
fn a_damaged_definition_is_not_taken_for_a_missing_one() {
    let r = setup("damaged");
    r.w("usr/share/imvscan/feeds/paid.toml", "[provider\n");
    let (c, _, e) = r.cmd(&["signatures", "compile"], None);
    assert!(c == 3 && e.contains("usr/share/imvscan/feeds/paid.toml") && !e.contains("no definition"), "{c} {e}");
    r.paid_policy("expiry_policy = \"provider-defined\"");
    r.w("etc/imvscan/feeds.d/paid.toml", "[feed\n");
    let (c, _, e) = r.cmd(&["signatures", "compile"], None);
    assert!(c == 3 && e.contains("etc/imvscan/feeds.d/paid.toml"), "{c} {e}");
}

#[test]
fn rules_without_a_recorded_provider_are_not_used() {
    let r = setup("noprovider");
    r.manifest("000001", |m| {
        for s in m["sources"].as_array_mut().unwrap().iter_mut().filter(|s| s["provider"] == "paid") {
            s.as_object_mut().unwrap().remove("provider");
        }
    });
    let v = r.scan("all", 1);
    assert_eq!(rules(&v), WITHOUT_PAID);
    let n = &v["signatures"]["not_used"][0];
    assert_eq!(
        (n["provider"].as_str(), n["state"].as_str(), n["rules_not_used"].is_null()),
        (Some(""), Some("not_recorded"), true),
        "{n:#}"
    );
    assert_eq!(r.scan("paid", 2)["result"], "INCOMPLETE");
    assert_eq!(r.cmd(&["signatures", "activate", "000001"], None).0, 3);
    // A new compile records it again.
    r.compile();
    assert_eq!(rules(&r.scan("all", 1)), ALL);
}

#[test]
fn rollback_passes_over_a_generation_that_may_not_be_used_and_says_so() {
    let r = setup("rollback");
    // 1 with paid, 2 without, 3 with, 4 without.
    for (i, expires) in [PAST, FUTURE, PAST].iter().enumerate() {
        r.paid_until(expires);
        assert_eq!(r.compile()["generation"], format!("{:06}", i + 2));
    }
    let v = r.json(&["signatures", "rollback"], 0);
    assert_eq!((v["rolled_back_from"].as_str(), v["activated"].as_str()), (Some("000004"), Some("000002")));
    assert!(v["passed_over"][0].as_str().unwrap().contains("000003") && v["passed_over"].to_string().contains("paid"), "{v:#}");
    assert_eq!(rules(&r.scan("all", 1)), WITHOUT_PAID);
    // Renewed: the generation can be used again.
    r.paid_until(FUTURE);
    r.json(&["signatures", "activate", "000003"], 0);
    assert_eq!(rules(&r.scan("all", 1)), ALL);
}

#[test]
fn a_cached_result_of_a_provider_that_may_not_be_used_is_not_reported() {
    let r = setup("cache");
    assert_eq!(rules(&r.scan("all", 1)), ALL);
    let v = r.scan("all", 1);
    assert_eq!((rules(&v).len(), v["counts"]["files_cache_hit"].as_u64()), (5, Some(5)));
    r.paid_until(PAST);
    let v = r.scan("all", 1);
    assert_eq!((rules(&v), v["counts"]["files_cache_hit"].as_u64()), (WITHOUT_PAID.map(String::from).to_vec(), Some(0)));
    // What the comparison says about the files that only this provider detected.
    let c = r.json(&["report", "compare", "--json"], 0);
    let c = &c["comparison"]["changes"];
    assert_eq!(c["gone"]["count"], 0, "not found is not the same as gone: {c:#}");
    assert_eq!(
        (c["not_verified"]["count"].as_u64(), c["not_verified"]["files"][0]["reason"].as_str()),
        (Some(1), Some("provider_not_used")),
        "{c:#}"
    );
    // Back again.
    r.paid_until(FUTURE);
    assert_eq!(rules(&r.scan("all", 1)), ALL);
}

#[test]
fn a_scan_after_a_killed_one_asks_again() {
    let r = setup("resume");
    let tree = r.s("all");
    assert_eq!(r.cmd(&["scan", &tree], Some("kill:after_scan")).0, -1);
    r.paid_until(PAST);
    let v = r.scan("all", 1);
    assert_eq!(rules(&v), WITHOUT_PAID);
}

/// Asked once, when the rules are loaded: a running scan keeps the rules it started with.
#[test]
fn eligibility_is_decided_when_the_rules_are_loaded() {
    let r = setup("long");
    let paths = imvscan::platform::paths::Paths::resolve(Some(&r.0), false).unwrap();
    let running = imvscan::generation::load(&paths, None).unwrap();
    r.paid_until(PAST);
    let next = imvscan::generation::load(&paths, None).unwrap();
    let active = |l: &imvscan::generation::Loaded| imvscan::reporting::active_rules(&l.rules);
    assert_eq!((active(&running), active(&next)), (5, 3));
    assert!(running.eligibility.not_used.is_empty());
    assert_eq!(next.eligibility.not_used.len(), 1);
    // The free and own rules are not only counted: they are what a compile without the provider has.
    r.compile();
    let new = imvscan::generation::load(&paths, None).unwrap();
    let fp = |l: &imvscan::generation::Loaded| imvscan::generation::fingerprints(&l.manifest, 1024);
    assert_eq!(fp(&next), fp(&new));
    assert_ne!(fp(&next), fp(&running));
}

#[test]
fn a_clock_that_was_set_back_does_not_extend_an_authorization() {
    // An earlier compile, then an earlier scan, recorded a time after the end of the authorization.
    let r = setup("clock-gen");
    r.paid_until("2090-01-01");
    r.manifest("000001", |m| m["created_at"] = "2091-02-03T04:05:06.000Z".into());
    refused(&r, "expired", "authorization expired on 2090-01-01");
    assert!(r.text(&["doctor"], 3).contains("2091-02-03"));
    r.manifest("000001", |m| m["created_at"] = "2026-01-01T00:00:00.000Z".into());
    fs::remove_dir_all(r.p("var/lib/imvscan/db")).unwrap();
    assert_eq!(rules(&r.scan("all", 1)), ALL);

    let db = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
    db.execute("UPDATE scans SET started_at = '2091-02-03T04:05:06.000Z', started_unix = 3821400306", []).unwrap();
    drop(db);
    let v = r.scan("all", 1);
    assert_eq!(rules(&v), WITHOUT_PAID);
    assert!(v["signatures"]["not_used"].to_string().contains("clock"), "{v:#}");
    let (c, _, e) = r.cmd(&["signatures", "activate", "000001"], None);
    assert!(c == 3 && e.contains("clock"), "{e}");
    // The free rules have no date: the clock does not matter to them.
    assert_eq!(rules(&r.scan("free", 1)), ["Free.Rule"]);
}

/// OD-V030-15: with no other source left there is no scan and no result, and the reason is said.
#[test]
fn a_scan_without_any_source_left_is_refused_and_says_why() {
    let r = setup("last-source");
    r.w("etc/imvscan/feeds.d/free.toml", "[feed]\nenabled = false\n");
    fs::remove_file(r.p("etc/imvscan/rules.d/own.ndb")).unwrap();
    fs::remove_file(r.p("etc/imvscan/rules.d/own.ign2")).unwrap();
    r.compile();
    assert_eq!(rules(&r.scan("all", 1)), ["Paid.Rule", "Paid.Shared"]);
    let recorded = || r.json(&["report", "list", "--json"], 0)["scans"].as_array().unwrap().len();
    let before = recorded();
    r.paid_until(PAST);
    for format in ["json", "human"] {
        let (c, o, e) = r.cmd(&["scan", "--format", format, &r.s("paid")], None);
        assert_eq!((c, o.as_str()), (3, ""), "{format}: {e}");
        assert!(e.contains("paid") && e.contains("authorization expired on 2020-01-01"), "{format}: {e}");
    }
    assert_eq!(recorded(), before, "a refused scan was recorded");
    r.paid_until(FUTURE);
    assert_eq!(rules(&r.scan("all", 1)), ["Paid.Rule", "Paid.Shared"]);
}

#[test]
fn a_provider_that_demands_deletion_is_named_with_the_places_of_its_data() {
    let r = setup("delete");
    r.paid_policy("expiry_policy = \"delete-on-expiry\"");
    assert_eq!(rules(&r.scan("all", 1)), ALL);
    r.paid_until(PAST);
    refused(&r, "withdrawal_required", "authorization expired on 2020-01-01");
    r.compile();
    // Not in the generation any more, but the data is still there: iMVScan names it and deletes nothing itself.
    let t = r.text(&["doctor"], 3);
    let (generation, snapshots) = ("var/lib/imvscan/signatures/generations/000001", "var/lib/imvscan/feeds/paid/handoff");
    assert!(t.contains("deletion") && t.contains(generation) && t.contains(snapshots) && !t.contains("generations/000002"), "{t}");
    assert!(r.p(generation).exists() && r.p(snapshots).exists());
}

#[test]
fn an_expired_provider_stays_in_use_only_if_its_terms_expressly_permit_it() {
    let r = setup("permitted");
    let permit = |more: &str| r.paid(true, &format!("{}\n{more}", licence(PAST)));
    // The policy alone, or the reference alone, is not enough.
    r.paid_policy("expiry_policy = \"continued-use-permitted\"");
    permit("");
    refused(&r, "expired", "authorization expired");
    permit("continued_use_reference = \"TERMS-7\"\ncontinued_use_until = \"2021-01-01\"");
    refused(&r, "expired", "authorization expired");
    r.paid_policy("expiry_policy = \"provider-defined\"");
    permit("continued_use_reference = \"TERMS-7\"");
    refused(&r, "expired", "authorization expired");

    r.paid_policy("expiry_policy = \"continued-use-permitted\"");
    permit("continued_use_reference = \"TERMS-7\"\ncontinued_use_until = \"2099-01-01\"");
    let v = r.scan("all", 1);
    assert_eq!(rules(&v), ALL);
    let w = &v["signatures"]["warnings"];
    assert_eq!((w[0]["provider"].as_str(), w[0]["state"].as_str()), (Some("paid"), Some("expired_permitted")), "{w:#}");
    let (c, text, err) = r.cmd(&["scan", "--format", "human", &r.s("excluded")], None);
    assert_eq!(c, 0, "a warning does not change the result");
    assert!(text.contains("TERMS-7") && err.contains("TERMS-7") && r.text(&["doctor"], 0).contains("TERMS-7"), "{text} {err}");
    r.json(&["signatures", "activate", "000001"], 0);
    // Continued use is not new data.
    let (c, _, e) = r.cmd(&["feeds", "import", "paid", &r.s("incoming/paid")], None);
    assert!(c == 3 && e.contains("expired"), "{e}");
}

#[test]
fn old_rules_of_an_authorized_provider_are_used_with_a_warning() {
    let r = setup("stale");
    r.paid_policy("expiry_policy = \"provider-defined\"\nmax_age_days = 30");
    assert_eq!(r.scan("excluded", 0)["signatures"]["warnings"], serde_json::json!([]));
    r.manifest("000001", |m| {
        for s in m["sources"].as_array_mut().unwrap().iter_mut().filter(|s| s["provider"] == "paid") {
            s["snapshot"] = "20200102T030405678Z-1".into();
        }
    });
    let v = r.scan("all", 1);
    assert_eq!(rules(&v), ALL);
    assert_eq!(v["signatures"]["warnings"][0]["state"], "stale", "{v:#}");
    let (c, text, err) = r.cmd(&["scan", "--format", "human", &r.s("excluded")], None);
    assert_eq!(c, 0);
    for t in [text, err, r.text(&["report", "latest"], 0), r.text(&["doctor"], 0)] {
        assert!(t.contains("paid") && t.contains("2020-01-02"), "{t}");
    }
    r.json(&["signatures", "activate", "000001"], 0);
}

/// The date that the server gave is the age of the data, and not a later import. It counts for that content only.
#[test]
fn old_data_that_was_imported_today_is_old() {
    let r = setup("server-date");
    r.paid_policy("expiry_policy = \"provider-defined\"\nmax_age_days = 30");
    let mut sha = String::new();
    r.manifest("000001", |m| {
        let s = m["sources"].as_array().unwrap().iter().find(|s| s["provider"] == "paid").unwrap();
        sha = s["sha256"].as_str().unwrap().into();
    });
    let warnings = |sha: &str| {
        let known = serde_json::json!({ "paid.ndb": { "sha256": sha, "etag": null, "last_modified": "Thu, 02 Jan 2020 03:04:05 GMT" } });
        r.w("var/lib/imvscan/feeds/paid/validators.json", known.to_string());
        r.scan("excluded", 0)["signatures"]["warnings"].clone()
    };
    assert_eq!(warnings(&"0".repeat(64)), serde_json::json!([]), "the date of other content");
    let w = warnings(&sha);
    assert_eq!(w[0]["state"], "stale", "{w}");
    assert!(w[0]["text"].as_str().unwrap().contains("its newest file is from 2020-01-02"), "{w}");
}

#[test]
fn without_any_usable_rule_the_scanner_is_not_ready() {
    let r = setup("notready");
    r.w("etc/imvscan/feeds.d/free.toml", "[feed]\nenabled = false\n");
    fs::remove_file(r.p("etc/imvscan/rules.d/own.ndb")).unwrap();
    r.compile();
    r.paid_until(PAST);
    let (c, o, e) = r.cmd(&["scan", &r.s("all")], None);
    assert_eq!((c, o.as_str()), (3, ""), "{e}");
    assert!(e.contains("not ready") && e.contains("paid") && e.contains("expired on 2020-01-01"), "{e}");
}

#[test]
fn a_global_exclusion_ends_with_its_provider_and_own_exclusions_stay() {
    let r = setup("global");
    r.w("incoming/paid/paid.ign2", "Free.Rule\nFree.Shared\n");
    let global = |expires: &str| r.paid(true, &format!("{}\n[exclusions]\nscope = \"global\"", licence(expires)));
    global(FUTURE);
    r.json(&["feeds", "import", "paid", &r.s("incoming/paid")], 0);
    r.compile();
    assert_eq!(rules(&r.scan("all", 1)), ["Own.Rule", "Paid.Rule", "Paid.Shared"]);
    global(PAST);
    let v = r.scan("all", 1);
    assert_eq!(rules(&v), WITHOUT_PAID, "the free rules are back, Own.Excluded is not");
}

#[test]
fn metrics_do_not_count_rules_that_are_not_used() {
    let r = setup("metrics");
    let line = |v: u32| format!("imvscan_signatures_active{{provider=\"paid\"}} {v}");
    assert!(r.text(&["metrics", "show"], 0).contains(&line(2)));
    r.paid_until(PAST);
    let t = r.text(&["metrics", "show"], 0);
    assert!(t.contains(&line(0)), "{t}");
}

/// The compile that runs with a package update must not turn an incomplete result into a clean one.
#[test]
fn an_expired_provider_stays_expected_after_a_compile_left_it_out() {
    let r = setup("left-out");
    r.paid_until(PAST);
    r.compile();
    let v = r.scan("paid", 2);
    let n = &v["signatures"]["not_used"][0];
    assert_eq!((n["provider"].as_str(), n["state"].as_str(), n["in_generation"].as_bool()), (Some("paid"), Some("expired"), Some(false)));
    assert_eq!(v["detection_coverage"]["coverage"], "PARTIAL");
    assert_eq!(v["detection_coverage"]["providers_not_used"], serde_json::json!(["paid"]));
    assert_eq!(rules(&r.scan("all", 1)), WITHOUT_PAID);
    let t = r.text(&["doctor"], 3);
    assert!(t.contains("paid") && t.contains("authorization expired on 2020-01-01"), "{t}");
    // The generation itself has nothing that may not be used: it can be activated.
    let id = r.current();
    r.json(&["signatures", "activate", &id], 0);
    // Renewed, but still not in the generation: said, with the command.
    r.paid_until(FUTURE);
    let v = r.scan("paid", 0);
    assert_eq!(
        (v["signatures"]["warnings"][0]["state"].as_str(), statement(&v, "detection_coverage")),
        (Some("not_compiled"), "limited".into())
    );
    assert!(v["signatures"]["warnings"][0]["text"].as_str().unwrap().contains("imvscan signatures compile"));
    r.compile();
    assert_eq!(rules(&r.scan("all", 1)), ALL);
    // Switched off on purpose is no reason for a warning.
    r.paid(false, &licence(PAST));
    r.compile();
    let v = r.json(&["doctor", "--json"], 0);
    let c = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "provider_eligibility").unwrap();
    assert_eq!(c["level"], "ok", "{c:#}");
    let v = r.scan("paid", 0);
    assert_eq!((v["signatures"]["warnings"].as_array().unwrap().len(), statement(&v, "provider_availability")), (0, "complete".into()));
}

// ---------------------------------------------------------------------------------------------
// Licence, data and availability of a commercial provider
// ---------------------------------------------------------------------------------------------

fn statement(v: &Value, code: &str) -> String {
    let all = v["overview"]["statements"].as_array().unwrap();
    let codes: Vec<&str> = all.iter().map(|x| x["code"].as_str().unwrap()).collect();
    assert_eq!(codes, ["scan_completion", "detection_result", "detection_coverage", "cms_integrity", "provider_availability"]);
    all.iter().find(|x| x["code"] == code).unwrap()["state"].as_str().unwrap().into()
}

/// licence, database, availability, used
fn states(v: &Value, provider: &str) -> [String; 4] {
    let x = v["signatures"]["provider_states"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["provider"] == provider)
        .unwrap_or_else(|| panic!("{v:#}"));
    let s = |k: &str| x[k]["state"].as_str().unwrap_or("null").to_string();
    [s("licence"), s("database"), s("availability"), x["used"].to_string()]
}

/// The date in `days` days (UTC).
fn day(days: i64) -> String {
    let t = std::time::SystemTime::now() + std::time::Duration::from_secs(days as u64 * 86_400);
    imvscan::platform::rfc3339_utc(t)[..10].to_string()
}

/// Settings of 0.2.0 stay valid: no date, no kind of licence and no rights are asked for, and nothing is
/// said about the licence.
#[test]
fn a_record_of_an_older_version_stays_valid_and_a_date_is_optional() {
    let r = setup("old");
    let old = "status = \"authorized\"\nreference = \"TEST-0001\"\nlocal_compilation = true";
    r.paid(true, old);
    r.compile();
    let v = r.scan("all", 1);
    assert_eq!(rules(&v), ALL);
    assert_eq!(states(&v, "paid"), ["null", "not_judged", "available", "true"]);
    assert_eq!((v["signatures"]["not_used"].clone(), v["signatures"]["warnings"].clone()), (serde_json::json!([]), serde_json::json!([])));
    r.json(&["feeds", "import", "paid", &r.s("incoming/paid")], 0);
    let list = r.json(&["feeds", "list"], 0);
    let p = list["providers"].as_array().unwrap().iter().find(|p| p["id"] == "paid").unwrap();
    assert!(p["licence"].is_null() && p["eligible"] == true && p["warnings"] == serde_json::json!([]), "{p:#}");
    let (_, text, err) = r.cmd(&["scan", "--format", "human", &r.s("excluded")], None);
    assert!(!(text + &err).to_lowercase().contains("licence"));
    // A date that is recorded is respected, and one that is not a date is refused.
    r.paid(true, &format!("{old}\nexpires = \"{PAST}\""));
    refused(&r, "expired", "authorization expired on");
    r.paid(true, &format!("{old}\nexpires = \"2099-02-30\""));
    refused(&r, "unauthorized", "not a date");
}

/// One row of the exit code table: the code without and with a finding of the free rules.
fn codes(r: &Root, clean: i32) -> Value {
    let v = r.scan("excluded", clean);
    let d = r.scan("free", 1);
    assert_eq!(d["result"], "DETECTED");
    assert_eq!(v["result"], if clean == 0 { "COMPLETE_NO_MATCH" } else { "INCOMPLETE" });
    v
}

#[test]
fn only_a_missing_provider_changes_the_exit_code_not_a_warning() {
    let r = setup("codes");
    r.paid_policy("expiry_policy = \"provider-defined\"\nmax_age_days = 30");
    let v = codes(&r, 0);
    assert_eq!(states(&v, "paid"), ["valid", "fresh", "available", "true"]);
    assert_eq!(v["signatures"]["warnings"], serde_json::json!([]));
    let says = |v: &Value, state: &str| {
        let w: Vec<&str> = v["signatures"]["warnings"].as_array().unwrap().iter().map(|w| w["state"].as_str().unwrap()).collect();
        assert_eq!(w, [state], "{v:#}");
        assert!(v["overview"]["attention"].to_string().contains("provider_warning"));
        assert_eq!((statement(v, "detection_coverage"), statement(v, "provider_availability")), ("full".into(), "complete".into()));
    };
    // The licence ends soon.
    r.paid_until(&day(20));
    says(&codes(&r, 0), "renewal_due");
    // Only the data is old.
    r.paid_until(FUTURE);
    r.manifest("000001", |m| {
        for s in m["sources"].as_array_mut().unwrap().iter_mut().filter(|s| s["provider"] == "paid") {
            s["snapshot"] = "20200102T030405678Z-1".into();
        }
    });
    let v = codes(&r, 0);
    says(&v, "stale");
    assert_eq!(states(&v, "paid"), ["valid", "stale", "available", "true"]);
    // Expired: the rules are there and could work. None of the other states follows from it.
    r.paid_policy("expiry_policy = \"provider-defined\"");
    r.paid_until(PAST);
    let v = codes(&r, 2);
    assert_eq!(states(&v, "paid"), ["expired", "not_judged", "available", "false"]);
    assert_eq!(states(&v, "free")[0], "null");
}

/// Each statement has its own value; none follows from another.
#[test]
fn the_report_makes_five_independent_statements() {
    let r = setup("statements");
    let all = |v: &Value| {
        ["scan_completion", "detection_result", "detection_coverage", "cms_integrity", "provider_availability"].map(|c| statement(v, c))
    };
    assert_eq!(all(&r.scan("excluded", 0)), ["complete", "no_match", "full", "not_requested", "complete"]);
    assert_eq!(all(&r.scan("free", 1)), ["complete", "detected", "full", "not_requested", "complete"]);
    r.paid_until(PAST);
    assert_eq!(all(&r.scan("excluded", 2)), ["complete", "no_match", "incomplete", "not_requested", "incomplete"]);
    assert_eq!(all(&r.scan("free", 1)), ["complete", "detected", "incomplete", "not_requested", "incomplete"]);
    let (_, text, _) = r.cmd(&["scan", "--format", "human", &r.s("excluded")], None);
    for t in [text, r.text(&["report", "latest"], 0), r.text(&["report", "html"], 0)] {
        for s in [
            "Scan completion: complete",
            "Detection result: no rule matched",
            "Detection coverage: incomplete (rules of paid not used)",
            "CMS integrity: not checked",
            "Provider availability: paid not used",
        ] {
            assert!(t.contains(s), "{s}: {t}");
        }
    }
}

/// A strong finding of the PHP analysis has a state of its own in text, HTML and JSON, and exit code 1 also
/// when an expected provider is not used.
#[test]
fn a_suspicious_file_is_never_reported_as_no_match() {
    let r = setup("suspicious");
    r.w("php/a.php", "<?php eval(base64_decode($x));\n");
    let check = |coverage: &str| {
        let v = r.scan("php", 1);
        assert_eq!((v["result"].as_str(), statement(&v, "detection_result")), (Some("SUSPICIOUS"), "suspicious".into()));
        assert_eq!(statement(&v, "detection_coverage"), coverage);
        let (code, text, _) = r.cmd(&["scan", "--format", "human", &r.s("php")], None);
        assert_eq!(code, 1);
        for t in [text, r.text(&["report", "latest"], 0), r.text(&["report", "html"], 0)] {
            assert!(t.contains("Detection result: 1 file is suspicious (PHP analysis), none is detected"), "{t}");
            assert!(!t.contains("Detection result: no rule matched"), "{t}");
        }
        let latest = r.json(&["report", "latest", "--json"], 0);
        assert_eq!(statement(&latest, "detection_result"), "suspicious");
    };
    check("full");
    r.paid_until(PAST);
    check("incomplete");
    // The same provider without a finding: 2. With a detected and a suspicious file: both numbers.
    r.scan("excluded", 2);
    let mixed = r.p("mixed");
    std::fs::create_dir_all(&mixed).unwrap();
    std::fs::copy(r.p("php/a.php"), mixed.join("a.php")).unwrap();
    for f in std::fs::read_dir(r.p("free")).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), mixed.join(f.file_name())).unwrap();
    }
    let v = r.scan("mixed", 1);
    assert_eq!((v["result"].as_str(), statement(&v, "detection_result")), (Some("DETECTED"), "detected".into()));
    let text = v["overview"]["statements"][1]["text"].as_str().unwrap();
    assert!(text.contains("matched a rule; 1 more suspicious"), "{text}");
    // Without the analysis the number is not known, and the report says so.
    let v = r.json(&["scan", "--no-php-analysis", "--format", "json", &r.s("php")], 2);
    let text = v["overview"]["statements"][1]["text"].as_str().unwrap();
    assert!(text.contains("suspicious files not known"), "{text}");
}

/// The stage is that of today, whether or not an earlier one was ever shown.
#[test]
fn a_renewal_notice_is_the_current_one_and_every_command_shows_it() {
    let r = setup("notice");
    for (days, stage) in [(40, None), (20, Some(30)), (10, Some(14)), (4, Some(7))] {
        r.paid_until(&day(days));
        let v = r.scan("excluded", 0);
        let l = &v["signatures"]["provider_states"].as_array().unwrap().iter().find(|p| p["provider"] == "paid").unwrap()["licence"];
        assert_eq!(l["renewal_notice"].as_i64(), stage, "{l:#}");
        let (c, text, err) = r.cmd(&["scan", "--format", "human", &r.s("excluded")], None);
        assert_eq!(c, 0);
        let shown =
            [text, err, r.text(&["doctor"], 0), r.text(&["status"], 0), r.text(&["feeds", "list"], 0), r.text(&["report", "feeds"], 0)];
        for t in shown {
            assert_eq!(t.contains("-day notice"), stage.is_some(), "{days}: {t}");
            if let Some(n) = stage {
                assert!(t.contains(&format!("{n}-day notice")) && t.contains(&day(days)), "{days}: {t}");
            }
        }
    }
    // A clock that was set back does not take the notice away.
    r.paid_until("2090-01-10");
    assert_eq!(r.scan("excluded", 0)["signatures"]["warnings"], serde_json::json!([]));
    r.manifest("000001", |m| m["created_at"] = "2090-01-09T23:59:59.000Z".into());
    let w = r.scan("excluded", 0)["signatures"]["warnings"].to_string();
    assert!(w.contains("1-day notice") && w.contains("1 day left"), "{w}");
    // The last day counts to its end, UTC.
    r.manifest("000001", |m| m["created_at"] = "2090-01-10T23:59:59.000Z".into());
    let w = r.scan("excluded", 0)["signatures"]["warnings"].to_string();
    assert!(w.contains("today is the last day"), "{w}");
    r.manifest("000001", |m| m["created_at"] = "2090-01-11T00:00:00.000Z".into());
    assert_eq!(r.scan("excluded", 2)["signatures"]["not_used"][0]["state"], "expired");
}

#[test]
fn a_provider_that_is_switched_on_without_rules_is_named() {
    let r = setup("idle");
    r.w("usr/share/imvscan/feeds/second.toml", def("second", "byol", true, "expiry_policy = \"provider-defined\""));
    // Known, but not switched on: nothing to say.
    let v = r.scan("excluded", 0);
    assert!(
        v["signatures"]["warnings"] == serde_json::json!([]) && !v["signatures"]["provider_states"].to_string().contains("second"),
        "{v:#}"
    );
    let on = |a: &str| r.w("etc/imvscan/feeds.d/second.toml", format!("[feed]\nenabled = true\n[authorization]\n{a}\n"));
    on(&licence(FUTURE));
    let v = r.scan("excluded", 0);
    assert_eq!(states(&v, "second"), ["valid", "no_data", "no_data", "false"]);
    assert_eq!((statement(&v, "detection_coverage"), statement(&v, "provider_availability")), ("limited".into(), "limited".into()));
    r.json(&["feeds", "import", "second", &r.s("incoming/paid")], 0);
    let v = r.scan("excluded", 0);
    assert_eq!(states(&v, "second")[2], "not_compiled");
    // Expected and not permitted, although it never gave a rule.
    on("status = \"pending\"");
    let v = r.scan("excluded", 2);
    assert_eq!(states(&v, "second")[0], "null");
    assert_eq!(
        (v["signatures"]["not_used"][0]["provider"].as_str(), v["signatures"]["not_used"][0]["state"].as_str()),
        (Some("second"), Some("unauthorized"))
    );
}

/// Free providers need nothing new.
#[test]
fn a_free_provider_needs_no_new_setting() {
    let r = setup("free");
    r.w("usr/share/imvscan/feeds/free2.toml", def("free2", "free", true, "expiry_policy = \"not-documented\""));
    let on = |a: &str| r.w("etc/imvscan/feeds.d/free2.toml", format!("[feed]\nenabled = true\n[authorization]\n{a}\n"));
    // Switched on without an authorization: left out as before, no effect on the result.
    on("status = \"none\"");
    let v = r.scan("excluded", 0);
    assert_eq!((v["signatures"]["not_used"].as_array().unwrap().len(), v["signatures"]["warnings"].as_array().unwrap().len()), (0, 0));
    // The result stays, but no statement claims that it was used.
    assert_eq!(statement(&v, "provider_availability"), "limited");
    on("status = \"authorized\"\nreference = \"TERMS\"\nlocal_compilation = true");
    r.json(&["feeds", "import", "free2", &r.s("incoming/free")], 0);
    r.compile();
    let v = r.scan("all", 1);
    assert_eq!(states(&v, "free2"), ["null", "not_judged", "available", "true"]);
    assert_eq!(states(&v, "free"), ["null", "not_judged", "available", "true"]);
    assert_eq!(v["signatures"]["not_used"], serde_json::json!([]));
}

/// Settings hold references. The credential itself is never read, so it cannot be shown.
#[test]
fn no_output_contains_a_credential() {
    let r = setup("secret");
    let marker = "SYNTHETIC-KEY-4711";
    r.w("etc/imvscan/secrets.d/paid", marker);
    r.w(
        "etc/imvscan/feeds.d/paid.toml",
        format!("[feed]\nenabled = true\ncredential_ref = \"paid\"\n[authorization]\n{}\n", licence(&day(4))),
    );
    let (_, o, e) = r.cmd(&["scan", "--format", "json", &r.s("all")], None);
    let mut all = o + &e;
    for a in [
        &["doctor"][..],
        &["status"],
        &["feeds", "list"],
        &["license", "show"],
        &["report", "feeds", "--json"],
        &["report", "html"],
        &["metrics", "show"],
    ] {
        let (_, o, e) = r.cmd(a, None);
        all += &(o + &e);
    }
    assert!(all.contains("7-day notice") && !all.contains(marker));
}
