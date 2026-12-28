// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Data of commercial providers with the shipped definitions and synthetic rules: known files, selection, update from a local directory, refused files, age of the data, proof of use
// Implements: ADR-037, ADR-040, ADR-048
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fixture tests with synthetic providers and rules
// =============================================================================
//! The data of the providers in `data/feeds` that sell signatures. Their real definitions are used; every
//! rule and hash here is invented. No provider data, no credentials, no network.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::RwLock;
use std::time::Duration;

use imvscan::config::Config;
use imvscan::feeds::Registry;
use imvscan::generation::{
    self,
    update::{Options, Outcome},
};
use imvscan::governor::{JobKind, heavy};
use imvscan::platform::CancelToken;
use imvscan::platform::disk::Level;
use imvscan::platform::paths::Paths;
use imvscan::state::{Db, updates::UpdateHistory};
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

/// A child process holds a copy of every lock of this process until it has started its program. So no test
/// starts one while another test is inside the library, which these programs never do themselves.
static FORK: RwLock<()> = RwLock::new(());

fn output(c: &mut Command) -> std::process::Output {
    let child = {
        let _starting = FORK.read().unwrap_or_else(|e| e.into_inner());
        c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
    };
    child.wait_with_output().unwrap()
}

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
        c.env("IMVSCAN_TEST", "1").env_remove("IMVSCAN_FAULT").arg("--root").arg(&*self.0).args(args);
        if let Some(f) = fault {
            c.env("IMVSCAN_FAULT", f);
        }
        let o = output(&mut c);
        (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str], want: i32) -> Value {
        let (c, o, e) = self.cmd(args, None);
        assert_eq!(c, want, "{args:?}: {o} {e}");
        serde_json::from_str(&o).unwrap_or_else(|x| panic!("{args:?}: {x}: {o}"))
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
    /// The administrator's record: switched on and authorised, with `more` sections.
    fn settings(&self, provider: &str, more: &str) {
        let a = "status = \"authorized\"\nreference = \"TEST-0001\"\nlocal_compilation = true";
        self.w(&format!("etc/imvscan/feeds.d/{provider}.toml"), format!("[feed]\nenabled = true\n[authorization]\n{a}\n{more}"));
    }
}

const PROVIDERS: [&str; 2] = ["securiteinfo", "malwareexpert"];

/// A pattern rule with a marker that a test file can contain.
fn rule(name: &str, marker: &str) -> String {
    format!("{name}:0:*:{}\n", marker.bytes().map(|x| format!("{x:02x}")).collect::<String>())
}

/// The shipped definitions, and a record of the administrator as 0.2.0 has it.
fn root(tag: &str, provider: &str, more: &str) -> Root {
    let r = Root::new(tag);
    for e in fs::read_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/feeds")).unwrap() {
        let p = e.unwrap().path();
        let text = fs::read_to_string(&p).unwrap();
        // The free rules are not installed here: what is left are the providers without data.
        if !text.contains("method = \"bundled\"") {
            r.w(&format!("usr/share/imvscan/feeds/{}", p.file_name().unwrap().to_str().unwrap()), text);
        }
    }
    r.settings(provider, more);
    r.w("etc/imvscan/rules.d/own.ndb", rule("Own.Rule", "own-marker"));
    r
}

fn names(v: &Value) -> Vec<String> {
    let files = v["files"].as_array().unwrap().iter();
    let f = files.flat_map(|f| ["findings", "other_findings"].map(|k| f[k].as_array().cloned().unwrap_or_default())).flatten();
    let mut ids: Vec<String> = f.map(|x| x["rule_name"].as_str().unwrap().into()).collect();
    ids.sort();
    ids
}

// ---------------------------------------------------------------------------------------------
// Known files and selection
// ---------------------------------------------------------------------------------------------

/// SI-CAT-1: each file has a class, an applicability and a line of text.
#[test]
fn the_shipped_definitions_describe_every_file() {
    let r = root("catalogue", "securiteinfo", "");
    let list = r.json(&["feeds", "list"], 0);
    for (id, count, off) in [("securiteinfo", 15, 5), ("malwareexpert", 6, 1)] {
        let p = list["providers"].as_array().unwrap().iter().find(|p| p["id"] == id).unwrap();
        let d = p["databases"].as_array().unwrap();
        assert_eq!((d.len(), d.iter().filter(|x| x["default"] == false).count()), (count, off), "{id}");
        assert!(d.iter().all(|x| !x["category"].is_null() && !x["applies_to"].is_null() && !x["about"].as_str().unwrap().is_empty()));
        // What cannot be used is not a default, and the text says so.
        for x in d.iter().filter(|x| x["supported"] == false) {
            assert!(x["default"] == false && x["about"].as_str().unwrap().contains("Not supported"), "{x}");
        }
    }
}

/// UX-1: only the selected files are compiled. Without a selection: all but the rules for mail.
#[test]
fn the_selection_decides_what_is_compiled() {
    let r = root("select", "securiteinfo", "");
    for (file, name) in
        [("javascript", "Js"), ("spam_marketing", "Spam"), ("securiteinfo-pua-app-and-vulnerabilities", "Pua"), ("unknown", "New")]
    {
        r.w(&format!("in/{file}.ndb"), rule(name, "same-marker"));
    }
    r.w("t/x", "Subject: x\nTo: y\n\n..same-marker..");
    r.json(&["feeds", "import", "securiteinfo", &r.s("in")], 0);
    let (c, _, e) = r.cmd(&["signatures", "compile"], None);
    assert!(c == 0 && e.contains("not used by default: spam_marketing.ndb of securiteinfo."), "{c} {e}");
    assert_eq!(names(&r.scan("t", 1)), ["Js", "New", "Pua"]);
    let manifest = |id: &str| -> Value {
        serde_json::from_slice(&fs::read(r.p(&format!("var/lib/imvscan/signatures/generations/{id}/manifest.json"))).unwrap()).unwrap()
    };
    let of = |m: &Value, file: &str| m["databases"].as_array().unwrap().iter().find(|d| d["file"] == file).unwrap().clone();
    let m = manifest("000001");
    let spam = of(&m, "spam_marketing.ndb");
    assert_eq!(
        (spam["selected"].as_bool(), spam["category"].as_str(), spam["applies_to"].as_str()),
        (Some(false), Some("spam"), Some("mail"))
    );
    let new = of(&m, "unknown.ndb");
    assert!(new["selected"] == true && new.get("category").is_none(), "{new}");
    assert_eq!(of(&m, "securiteinfo-pua-app-and-vulnerabilities.ndb")["category"], "pua_or_vulnerability");
    // A file that was left out is a choice: nothing is missing.
    let v = r.scan("t", 1);
    assert_eq!((v["signatures"]["not_used"].clone(), v["signatures"]["warnings"].clone()), (serde_json::json!([]), serde_json::json!([])));
    assert!(!v["rule_coverage"].to_string().contains("spam"), "{}", v["rule_coverage"]);

    r.settings("securiteinfo", "[databases]\nenabled = [\"spam_marketing.ndb\"]\n");
    assert!(!r.cmd(&["signatures", "compile"], None).2.contains("not used by default"), "a choice needs no notice");
    assert_eq!(names(&r.scan("t", 0)), ["Spam"]);
    assert_eq!(of(&manifest("000002"), "javascript.ndb")["selected"], false);
    // Nothing of the import is selected: the other rules go on, and it is not compiled at every scan.
    r.settings("securiteinfo", "[databases]\nenabled = [\"securiteinfo.hdb\"]\n");
    r.compile();
    assert_eq!(names(&r.scan("t", 0)), Vec::<String>::new());
    assert_eq!(r.current(), "000003");
    for bad in ["enabled = []", "enabled = [\"../x.ndb\"]", "enabled = [\"a.ndb\", \"a.ndb\"]", "files = []"] {
        r.settings("securiteinfo", &format!("[databases]\n{bad}\n"));
        let (c, _, e) = r.cmd(&["signatures", "compile"], None);
        assert!(c == 3 && e.contains("securiteinfo.toml"), "{bad}: {c} {e}");
    }
}

/// `default = false` has the same effect in every place, for every file of the shipped definitions: it is imported, and
/// neither shown as selected nor compiled. What iMVScan cannot use is never active, also when it is chosen.
#[test]
fn a_file_that_is_off_by_default_is_off_everywhere() {
    for provider in PROVIDERS {
        let r = root("defaults", provider, "");
        let status =
            |r: &Root| r.json(&["feeds", "status", provider, "--json"], 0)["providers"][0]["databases"].as_array().unwrap().clone();
        let known = status(&r);
        let md5 = |n: usize| format!("{n:032x}");
        for (n, d) in known.iter().enumerate() {
            let file = d["file"].as_str().unwrap();
            let text = match file.rsplit('.').next().unwrap() {
                "ndb" => rule(&format!("N{n}"), &format!("marker-{n}")),
                "hdb" => format!("{}:{}:H{n}\n", md5(n + 1), n + 10),
                "hsb" => format!("{}{}:{}:S{n}\n", md5(n + 1), md5(n + 2), n + 10),
                "ldb" => format!("L{n};Engine:51-255,Target:0;0;{}\n", "6162636465666768"),
                "yara" => format!("rule Y{n} {{ strings: $a = \"yara-marker-{n}\" condition: $a }}\n"),
                _ => "x:1:y\n".to_string(),
            };
            r.w(&format!("in/{file}"), text);
        }
        r.json(&["feeds", "import", provider, &r.s("in")], 0);
        let (c, _, e) = r.cmd(&["signatures", "compile"], None);
        assert_eq!(c, 0, "{e}");
        let list = r.json(&["feeds", "list"], 0);
        let catalogue = list["providers"].as_array().unwrap().iter().find(|p| p["id"] == provider).unwrap()["databases"].clone();
        let now = status(&r);
        assert_eq!(now.len(), known.len());
        let mut off = 0;
        for d in &now {
            let c = catalogue.as_array().unwrap().iter().find(|c| c["file"] == d["file"]).unwrap();
            let on = c["default"].as_bool().unwrap();
            assert_eq!([&c["selected"], &d["selected"], &d["active"]].map(|x| x.as_bool()), [Some(on); 3], "{d}");
            assert!(d["imported"] == true && d["rules_active"].is_null() != on, "{d}");
            assert_eq!(e.contains(&format!("{} of {provider}", d["file"].as_str().unwrap())), !on, "{e}");
            off += usize::from(!on);
        }
        assert!(off > 0 && off < now.len());

        // Chosen, and not usable: it is in the generation, and no view calls it active.
        let unusable = now.iter().find(|d| d["supported"] == false).unwrap()["file"].as_str().unwrap().to_string();
        let usable = now.iter().find(|d| d["active"] == true && d["class"] == "malware").unwrap()["file"].as_str().unwrap().to_string();
        r.settings(provider, &format!("[databases]\nenabled = [\"{unusable}\", \"{usable}\"]\n"));
        r.compile();
        let active = |r: &Root| -> Vec<String> {
            status(r).iter().filter(|d| d["active"] == true).map(|d| d["file"].as_str().unwrap().to_string()).collect()
        };
        assert_eq!(active(&r), [usable]);
        let (_, text, _) = r.cmd(&["feeds", "status", "--format", "human"], None);
        let line = text.lines().find(|l| l.contains("BY HAND")).unwrap_or_else(|| panic!("{text}"));
        assert!(line.split_once("BY HAND").unwrap().1.split_whitespace().take(1).eq(["1/1"]), "{text}");
    }
}

/// The date of the files, their import and the last run of an update are three things.
#[test]
fn the_view_tells_the_date_of_the_files_from_their_import() {
    let id = "securiteinfo";
    let r = watched("data-date", id);
    let one = |r: &Root| r.json(&["feeds", "status", id, "--json"], 0)["providers"][0].clone();
    let text = |r: &Root, args: &[&str]| r.cmd(&[args, &["--format", "human"]].concat(), None).1;
    let line = |t: &str, k: &str| t.lines().find(|l| l.starts_with(k)).unwrap_or_else(|| panic!("{k}: {t}")).to_string();
    let (today, never) = (now()[..10].to_string(), "never");
    // Imported by hand: no update has run, and nothing says that no file came.
    let p = one(&r);
    assert!(p["data_date"].is_null() && p["data_age_days"].is_null() && p["last_success"].is_null() && p["overdue"] == false, "{p}");
    assert_eq!(p["imported_at"].as_str().unwrap()[..10], today);
    let (list, detail) = (text(&r, &["feeds", "status"]), text(&r, &["feeds", "status", id]));
    let l = line(&list, id);
    assert!(l.contains("BY HAND") && l.contains("not known") && l.contains(&today) && l.ends_with(" none"), "{list}");
    assert!(line(&detail, "File date").contains("not known") && line(&detail, "Imported").contains(&today), "{detail}");
    assert!(line(&detail, "Last update run").ends_with(" none") && !detail.contains(never) && !list.contains(never), "{detail}");
    for t in [text(&r, &["signatures", "status"]), text(&r, &["feeds", "list"])] {
        assert!(t.contains("imported") && !t.contains("data from") && t.contains(&today), "{t}");
    }

    // The server gave a date for one of the files.
    let sha = |f: &str| imvscan::feeds::sha256_hex(&fs::read(r.p(&format!("in/{f}"))).unwrap());
    let known = |sha: &str, date: &str| {
        let v = serde_json::json!({ "a.ndb": { "sha256": sha, "etag": null, "last_modified": date } });
        r.w(&format!("var/lib/imvscan/feeds/{id}/validators.json"), v.to_string());
    };
    let old = "Thu, 02 Jan 2020 03:04:05 GMT";
    for (sha, date) in [("0".repeat(64), old), (sha("a.ndb"), "Fri, 02 Jan 2099 03:04:05 GMT"), (sha("a.ndb"), "yesterday")] {
        known(&sha, date);
        assert!(one(&r)["data_date"].is_null(), "{date}");
    }
    known(&sha("a.ndb"), old);
    let p = one(&r);
    assert_eq!((p["data_date"].as_str(), p["overdue"].as_bool()), (Some("2020-01-02T03:04:05.000Z"), Some(false)), "no update is set up");
    assert!(p["data_age_days"].as_u64().unwrap() > 2000);
    let of = |f: &str| p["databases"].as_array().unwrap().iter().find(|d| d["file"] == f).unwrap()["data_date"].clone();
    assert_eq!((of("a.ndb").as_str(), of("b.ndb").is_null()), (Some("2020-01-02T03:04:05.000Z"), true));
    assert!(line(&text(&r, &["feeds", "status", id]), "File date").contains("2020-01-02"));
    assert!(text(&r, &["signatures", "status"]).contains("data from 2020-01-02"));

    // An update that finds nothing new makes the files no younger, and it is not called a failure.
    assert_eq!(update(&r, id, false).outcome, "unchanged");
    let p = one(&r);
    assert_eq!((p["days_since_success"].as_u64(), p["overdue"].as_bool()), (Some(0), Some(true)), "{p}");
    for t in [text(&r, &["feeds", "status"]), r.cmd(&["report", "health"], None).1] {
        assert!(t.contains("work, but the newest file of the provider is") && !t.contains("does not work"), "{t}");
    }
}

// ---------------------------------------------------------------------------------------------
// Damaged and repeated files (command line)
// ---------------------------------------------------------------------------------------------

const OLD: &str = "20200102T030405678Z-1";

/// A generation with rules of the provider from two files, as good data.
fn good(tag: &str, provider: &str) -> Root {
    let r = root(tag, provider, "");
    r.w("in/a.ndb", (0..8).map(|i| rule(&format!("A{i}"), &format!("marker-a{i}"))).collect::<String>());
    r.w("in/b.ndb", rule("B0", "marker-b0") + &rule("B1", "marker-b1"));
    r.w("t/x", "..marker-a0..");
    r.json(&["feeds", "import", provider, &r.s("in")], 0);
    r.compile();
    assert_eq!(names(&r.scan("t", 1)), ["A0"]);
    r
}

fn edit_json(p: &Path, f: impl FnOnce(&mut Value)) {
    use std::os::unix::fs::PermissionsExt;
    let mut v: Value = serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
    f(&mut v);
    for x in [p.parent().unwrap(), p] {
        fs::set_permissions(x, fs::Permissions::from_mode(0o750)).unwrap();
    }
    fs::write(p, v.to_string()).unwrap();
}

/// Make the only snapshot one of 2020, also in the generation.
fn make_old(r: &Root, provider: &str) {
    let hand = r.p(&format!("var/lib/imvscan/feeds/{provider}/handoff"));
    let is = fs::read_dir(&hand).unwrap().next().unwrap().unwrap().path();
    fs::rename(is, hand.join(OLD)).unwrap();
    edit_json(&hand.join(OLD).join("manifest.json"), |m| m["id"] = OLD.into());
    edit_json(&r.p("var/lib/imvscan/signatures/generations/000001/manifest.json"), |m| {
        for s in m["sources"].as_array_mut().unwrap().iter_mut().filter(|s| s["provider"] == provider) {
            s["snapshot"] = OLD.into();
        }
    });
}

/// A damaged import: files without any usable rule replaced the working rules of the provider.
#[test]
fn a_damaged_file_does_not_replace_working_rules() {
    for provider in PROVIDERS {
        let r = good("damaged", provider);
        fs::remove_file(r.p("in/b.ndb")).unwrap();
        r.w("in/a.ndb", "<html>\n<body>Access denied</body>\n</html>\n");
        r.json(&["feeds", "import", provider, &r.s("in")], 0);
        let (c, _, e) = r.cmd(&["signatures", "compile"], None);
        assert!(c == 3 && e.contains(provider) && e.contains("10 active rules before, 0 after"), "{c} {e}");
        assert_eq!((r.current().as_str(), names(&r.scan("t", 1))), ("000001", vec!["A0".to_string()]));
        // The package's own compile must not fail for it, and does not take the files either.
        let v = r.json(&["signatures", "compile", "--if-needed"], 0);
        assert_eq!((r.current().as_str(), v["activated"].as_bool()), ("000001", Some(false)));
        // Good files are taken again.
        r.w("in/a.ndb", rule("C0", "marker-a0"));
        r.json(&["feeds", "import", provider, &r.s("in")], 0);
        r.compile();
        assert_eq!(names(&r.scan("t", 1)), ["C0"]);
    }
}

/// The same in a package upgrade: only `--if-needed` runs, and its exit code would break the transaction.
#[test]
fn a_package_upgrade_keeps_the_working_rules() {
    let r = good("upgrade", PROVIDERS[0]);
    fs::remove_file(r.p("in/b.ndb")).unwrap();
    r.w("in/a.ndb", "not a rule\n");
    r.json(&["feeds", "import", PROVIDERS[0], &r.s("in")], 0);
    for _ in 0..2 {
        r.json(&["signatures", "compile", "--if-needed"], 0);
        assert_eq!((r.current().as_str(), names(&r.scan("t", 1))), ("000001", vec!["A0".to_string()]));
    }
}

/// Switching a provider off is a decision: its rules go.
#[test]
fn a_provider_that_is_switched_off_loses_its_rules() {
    let r = good("off", PROVIDERS[1]);
    r.w(&format!("etc/imvscan/feeds.d/{}.toml", PROVIDERS[1]), "[feed]\nenabled = false\n");
    r.compile();
    assert_eq!(names(&r.scan("t", 0)), Vec::<String>::new());
}

/// Age of the data: the same files imported again counted as new data.
#[test]
fn the_same_files_again_do_not_make_the_data_younger() {
    for provider in PROVIDERS {
        let r = good("age", provider);
        let def = r.p(&format!("usr/share/imvscan/feeds/{provider}.toml"));
        let text = fs::read_to_string(&def).unwrap();
        let kept: String = text.lines().filter(|l| !l.starts_with("max_age_days")).map(|l| format!("{l}\n")).collect();
        fs::write(&def, kept.replace("[retention]\n", "[retention]\nmax_age_days = 30\n")).unwrap();
        let stale = |r: &Root| r.scan("t", 1)["signatures"]["warnings"].as_array().unwrap().iter().any(|w| w["state"] == "stale");
        assert!(!stale(&r));
        make_old(&r, provider);
        assert!(stale(&r));
        r.json(&["feeds", "import", provider, &r.s("in")], 0);
        r.compile();
        assert!(stale(&r), "{provider}: the files are the same as in 2020");
        r.w("in/a.ndb", rule("N0", "marker-a0"));
        r.w("in/b.ndb", rule("N1", "marker-b1"));
        r.json(&["feeds", "import", provider, &r.s("in")], 0);
        r.compile();
        assert!(!stale(&r), "{provider}: new files");
    }
}

// ---------------------------------------------------------------------------------------------
// Update from a local directory (library)
// ---------------------------------------------------------------------------------------------

/// Now, as the program writes it.
fn now() -> String {
    imvscan::state::now()
}

/// One update of the provider from `in/`.
fn update(r: &Root, provider: &str, accept_fewer: bool) -> Outcome {
    update_with(r, provider, &Options { accept_fewer, settle: Duration::ZERO, disk_defer: Level::NEVER })
}

fn update_with(r: &Root, provider: &str, o: &Options) -> Outcome {
    let paths = Paths::resolve(Some(&r.0), false).unwrap();
    let reg = Registry::load(&paths).unwrap();
    let st = reg.get(provider, &paths, &now()[..10]).unwrap();
    let _inside = FORK.write().unwrap_or_else(|e| e.into_inner());
    generation::update::update(&paths, &reg, &st, &now(), 0, o, &heavy::Gate::open()).unwrap()
}

fn code(o: &Outcome) -> (&'static str, Option<&'static str>) {
    (o.outcome, o.reason)
}

fn history(r: &Root, provider: &str) -> UpdateHistory {
    let paths = Paths::resolve(Some(&r.0), false).unwrap();
    Db::open_read(&paths.db_file()).unwrap().feed_update_history(provider).unwrap()
}

/// [`good`], with `in/` as the provider's directory.
fn watched(tag: &str, provider: &str) -> Root {
    let r = good(tag, provider);
    let a = "status = \"authorized\"\nreference = \"TEST-0001\"\nlocal_compilation = true";
    let text = format!("[feed]\nenabled = true\nimport_dir = \"{}\"\n[authorization]\n{a}\n", r.s("in"));
    r.w(&format!("etc/imvscan/feeds.d/{provider}.toml"), text);
    r
}

#[test]
fn an_update_takes_new_files_and_records_each_attempt() {
    for provider in PROVIDERS {
        let r = watched("update", provider);
        assert_eq!(code(&update(&r, provider, false)), ("unchanged", None));
        assert_eq!(r.current(), "000001", "nothing new, no new generation");
        r.w("in/a.ndb", (0..9).map(|i| rule(&format!("N{i}"), &format!("marker-a{i}"))).collect::<String>());
        let o = update(&r, provider, false);
        assert_eq!((code(&o), o.rules_before, o.rules_after), (("updated", None), Some(10), Some(11)), "{o:?}");
        assert_eq!((r.current().as_str(), names(&r.scan("t", 1))), ("000002", vec!["N0".to_string()]));
        let h = history(&r, provider);
        assert_eq!(h.last_success.unwrap().generation_after.as_deref(), Some("000002"));
        assert!(h.last_failure.is_none());
    }
}

/// Below the level for free space (here: always) new files wait; what is in use stays, and nothing new costs nothing.
#[test]
fn an_update_takes_no_new_files_when_space_is_short() {
    let p = PROVIDERS[0];
    let r = watched("space", p);
    let short = Options { accept_fewer: false, settle: Duration::ZERO, disk_defer: Level { percent: 100, ..Level::NEVER } };
    assert_eq!(code(&update_with(&r, p, &short)), ("unchanged", None));
    r.w("in/a.ndb", (0..9).map(|i| rule(&format!("N{i}"), &format!("marker-a{i}"))).collect::<String>());
    let o = update_with(&r, p, &short);
    assert_eq!((code(&o), r.current().as_str()), (("deferred", Some("disk")), "000001"), "{o:?}");
    assert!(o.detail.unwrap().contains("(100 % of the file system)"));
    assert_eq!(history(&r, p).last_failure.unwrap().reason.as_deref(), Some("disk"));
    // Postponed is not failed, in no view.
    let v = r.json(&["feeds", "status", p, "--json"], 0)["providers"][0].clone();
    assert_eq!((v["download"].as_str(), v["error"]["code"].as_str()), (Some("POSTPONED"), Some("disk")), "{v}");
    let (_, list, _) = r.cmd(&["feeds", "status", "--format", "human"], None);
    let line = list.lines().find(|l| l.starts_with(p)).unwrap();
    assert!(line.contains("POSTPONED") && !list.contains("FAILED"), "{list}");
    let health: Value = serde_json::from_str(&r.cmd(&["report", "health", "--json"], None).1).unwrap();
    let said = health["checks"].as_array().unwrap().iter().find(|c| c["check"] == "provider_updates").unwrap();
    let detail = said["detail"].as_str().unwrap();
    assert!(
        said["level"] == "warn" && detail.contains(&format!("the update of {p} was postponed: ")) && !detail.contains("does not work"),
        "{said}"
    );
    assert_eq!(code(&update(&r, p, false)), ("updated", None), "the same files, once there is space");
}

#[test]
fn an_update_that_would_lose_rules_is_refused_and_named() {
    let p = PROVIDERS[0];
    let r = watched("refuse", p);
    let stays = |r: &Root| assert_eq!((r.current().as_str(), names(&r.scan("t", 1))), ("000001", vec!["A0".to_string()]));
    let (a, b) = (fs::read(r.p("in/a.ndb")).unwrap(), fs::read(r.p("in/b.ndb")).unwrap());

    // One selected file has no rule any more: no option permits that.
    r.w("in/b.ndb", "<html>Access denied</html>\n");
    for accept in [false, true] {
        let o = update(&r, p, accept);
        assert!(o.outcome == "failed" && o.detail.as_ref().unwrap().contains("b.ndb"), "{o:?}");
        assert!(o.detail.unwrap().contains("10 active rules before, 8 after"));
        stays(&r);
    }
    assert_eq!(code(&update(&r, p, false)), ("failed", Some("refused_before")), "not compiled again");

    // More than half are gone: once, if the administrator says so.
    r.w("in/b.ndb", &b);
    r.w("in/a.ndb", rule("A0", "marker-a0") + &rule("A1", "marker-a1"));
    let o = update(&r, p, false);
    assert_eq!((code(&o), o.rules_before, o.rules_after), (("failed", Some("fewer_rules")), Some(10), Some(4)), "{o:?}");
    stays(&r);
    let f = history(&r, p).last_failure.unwrap();
    assert_eq!((f.reason.as_deref(), f.accept_fewer), (Some("fewer_rules"), false));
    assert_eq!(code(&update(&r, p, true)), ("updated", None));
    assert!(history(&r, p).last_success.unwrap().accept_fewer, "it is recorded");

    // No rule at all.
    for f in ["a", "b"] {
        r.w(&format!("in/{f}.ndb"), "nothing\n");
    }
    assert_eq!(code(&update(&r, p, true)), ("failed", Some("no_active_rules")));
    // The last good files come back: they are taken.
    r.w("in/a.ndb", &a);
    r.w("in/b.ndb", &b);
    assert_eq!(code(&update(&r, p, false)), ("updated", None));
}

/// A killed update leaves the rules in use and is shown as killed; the next one works.
#[test]
fn a_killed_update_changes_nothing_and_the_next_one_works() {
    let p = PROVIDERS[1];
    for point in ["feed_update_recorded", "import_before_publish", "compile_before_publish", "compile_before_activate"] {
        let r = watched("killed", p);
        r.w("in/b.ndb", rule("B0", "marker-b0") + &rule("B1", "marker-b1") + &rule("B2", "marker-b2"));
        let me = std::env::current_exe().unwrap();
        let mut c = Command::new(me);
        c.args(["--exact", "killed_update_child", "--ignored"])
            .env("IMVSCAN_FAULT", format!("kill:{point}"))
            .env("IMVSCAN_TEST_ROOT", &*r.0);
        let s = output(&mut c);
        assert!(!s.status.success(), "{point}");
        assert_eq!((r.current().as_str(), names(&r.scan("t", 1))), ("000001", vec!["A0".to_string()]), "{point}");
        assert_eq!(history(&r, p).last_failure.unwrap().outcome, "killed", "{point}");
        assert_eq!(code(&update(&r, p, false)), ("updated", None), "{point}");
        assert_eq!(names(&r.scan("t", 1)), ["A0"], "{point}");
    }
}

/// The process that the test above kills.
#[test]
#[ignore = "started by a_killed_update_changes_nothing_and_the_next_one_works"]
fn killed_update_child() {
    let paths = Paths::resolve(Some(Path::new(&std::env::var("IMVSCAN_TEST_ROOT").unwrap())), false).unwrap();
    let reg = Registry::load(&paths).unwrap();
    let st = reg.get(PROVIDERS[1], &paths, &now()[..10]).unwrap();
    let _ = generation::update::update(
        &paths,
        &reg,
        &st,
        &now(),
        0,
        &Options { accept_fewer: false, settle: Duration::ZERO, disk_defer: Level::NEVER },
        &heavy::Gate::open(),
    );
}

#[test]
fn an_update_respects_the_choice_and_the_unfinished_edits_of_the_administrator() {
    let p = PROVIDERS[0];
    let r = watched("choice", p);
    r.compile();
    r.json(&["signatures", "activate", "000001"], 0);
    r.w("etc/imvscan/rules.d/own.ndb", rule("Edit.Rule", "marker-a0"));
    r.w("in/b.ndb", rule("B0", "marker-b0") + &rule("B1", "marker-b1") + &rule("B2", "marker-b2"));
    assert_eq!(code(&update(&r, p, false)), ("not_activated", Some("administrator_choice")));
    assert_eq!(r.current(), "000001");
    assert_eq!(code(&update(&r, p, false)), ("unchanged", Some("administrator_choice")));
    r.json(&["signatures", "activate", "000003"], 0);
    assert_eq!(names(&r.scan("t", 1)), ["A0"], "the edit in rules.d waits for an explicit compile");
}

/// A job that has to end early, for example because the server was too busy for too long: every way that changes the rules in use
/// leaves them and the choice of the administrator as they were, and works afterwards.
#[test]
fn a_job_that_ends_early_leaves_the_rules_in_use_and_the_choice() {
    let p = PROVIDERS[0];
    let r = watched("stopped", p);
    r.compile();
    r.json(&["signatures", "activate", "000002"], 0);
    let paths = Paths::resolve(Some(&r.0), false).unwrap();
    let reg = Registry::load(&paths).unwrap();
    // Published, and the job ends before the activation.
    assert!(!generation::compile(&paths, &reg, &now(), false, 0, &heavy::Gate::open()).unwrap().activated);
    let state = || (r.current(), fs::read(paths.signatures.join("administrator-choice")).unwrap());
    let before = state();
    assert_eq!(before.0, "000002");
    let stopped = |name: &str, work: &dyn Fn(&heavy::Gate) -> bool| {
        let inside = FORK.write().unwrap_or_else(|e| e.into_inner());
        let cancel = CancelToken::new();
        let job = |gate: &heavy::Gate| {
            cancel.request(15);
            assert!(work(gate), "{name}: it did not fail");
        };
        let (cfg, kind) = (Config::default(), JobKind::SignatureActivate);
        let e = heavy::run_until(cancel.clone(), (&paths, &cfg), kind, &paths.signatures, Duration::ZERO, &mut |_| (), job).unwrap_err();
        drop(inside);
        assert!(e.is_deferred(), "{name}: {e}");
        assert!(state() == before, "{name}: the rules in use or the choice changed");
    };
    stopped("rollback", &|g| generation::rollback(&paths, 0, g).is_err());
    stopped("activate", &|g| generation::activate(&paths, "000003", 0, g).is_err());
    stopped("compile", &|g| generation::compile(&paths, &reg, &now(), true, 0, g).is_err());
    r.w("in/b.ndb", rule("B0", "marker-b0") + &rule("B1", "marker-b1") + &rule("B2", "marker-b2"));
    let st = reg.get(p, &paths, &now()[..10]).unwrap();
    let o = Options { accept_fewer: false, settle: Duration::ZERO, disk_defer: Level::NEVER };
    stopped("update", &|g| {
        code(&generation::update::update(&paths, &reg, &st, &now(), 0, &o, g).unwrap()) == ("deferred", Some("server_busy"))
    });
    generation::activate(&paths, "000003", 0, &heavy::Gate::open()).unwrap();
    assert_eq!(r.current(), "000003");
    assert_eq!(code(&update(&r, p, false)), ("not_activated", Some("administrator_choice")), "the new files are taken now");
}

// ---------------------------------------------------------------------------------------------
// Retention of signature copies
// ---------------------------------------------------------------------------------------------

fn entries(r: &Root, rel: &str) -> Vec<String> {
    let rd = fs::read_dir(r.p(rel)).into_iter().flatten().flatten();
    let mut v: Vec<String> = rd.map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

const GENERATIONS: &str = "var/lib/imvscan/signatures/generations";

/// The n-th set of new files, taken by an update.
fn next(r: &Root, provider: &str, n: usize) {
    r.w("in/b.ndb", (0..2 + n).map(|i| rule(&format!("B{i}"), &format!("marker-b{n}-{i}"))).collect::<String>());
    assert_eq!(code(&update(r, provider, false)), ("updated", None), "{n}");
}

#[test]
fn old_copies_of_signatures_are_removed_and_a_rollback_stays_possible() {
    for provider in PROVIDERS {
        let r = watched("retention", provider);
        for n in 1..=4 {
            next(&r, provider, n);
        }
        assert_eq!(entries(&r, GENERATIONS), ["000003", "000004", "000005"]);
        assert_eq!(entries(&r, &format!("var/lib/imvscan/feeds/{provider}/handoff")).len(), 3);
        assert_eq!(entries(&r, "var/lib/imvscan/signatures/staging"), Vec::<String>::new());
        for want in ["000004", "000003"] {
            r.json(&["signatures", "rollback"], 0);
            assert_eq!((r.current().as_str(), names(&r.scan("t", 1))), (want, vec!["A0".to_string()]));
        }
        // The chosen generation stays, whatever comes after it.
        r.w("in/b.ndb", rule("B0", "x0") + &rule("B1", "x1") + &rule("B2", "x2"));
        assert_eq!(code(&update(&r, provider, false)), ("not_activated", Some("administrator_choice")));
        assert!(entries(&r, GENERATIONS).contains(&"000003".to_string()));
    }
}

/// A scan that is loading a generation holds it; the removal is made up for by a later run.
#[test]
fn a_generation_in_use_is_not_removed() {
    use std::os::fd::AsFd;
    let p = PROVIDERS[0];
    let r = watched("inuse", p);
    let held = fs::File::open(r.p(&format!("{GENERATIONS}/000001"))).unwrap();
    rustix::fs::flock(held.as_fd(), rustix::fs::FlockOperation::LockShared).unwrap();
    for n in 1..=3 {
        next(&r, p, n);
    }
    assert_eq!(entries(&r, GENERATIONS), ["000001", "000002", "000003", "000004"]);
    r.json(&["signatures", "verify", "000001"], 0);
    drop(held);
    next(&r, p, 4);
    assert_eq!(entries(&r, GENERATIONS), ["000003", "000004", "000005"]);
}

#[test]
fn an_interrupted_removal_is_finished_by_the_next_run() {
    let p = PROVIDERS[0];
    for point in ["retention_moved", "retention_snapshot_moved"] {
        let r = good("interrupted", p);
        for n in 1..=3 {
            r.w("in/b.ndb", (0..2 + n).map(|i| rule(&format!("B{i}"), &format!("marker-b{n}-{i}"))).collect::<String>());
            r.json(&["feeds", "import", p, &r.s("in")], 0);
            let (c, _, _) = r.cmd(&["signatures", "compile"], (n == 3).then_some(&format!("kill:{point}")));
            assert_eq!(c, if n == 3 { -1 } else { 0 }, "{point}");
        }
        // The new generation was active before anything was removed.
        assert_eq!((r.current().as_str(), names(&r.scan("t", 1))), ("000004", vec!["A0".to_string()]), "{point}");
        let (c, _, text) = r.cmd(&["signatures", "compile"], None);
        assert!(c == 0 && text.contains("removed old copies of signatures: "), "{point}: {text}");
        assert_eq!(entries(&r, GENERATIONS), ["000003", "000004", "000005"], "{point}");
        assert_eq!(entries(&r, "var/lib/imvscan/signatures/staging"), Vec::<String>::new(), "{point}");
        let left = entries(&r, &format!("var/lib/imvscan/feeds/{p}"));
        assert!(left.iter().all(|e| !e.starts_with(".staging")), "{point}: {left:?}");
        assert_eq!(entries(&r, &format!("var/lib/imvscan/feeds/{p}/handoff")).len(), 2, "{point}");
    }
}

/// The first snapshot with the same files says how old the data is: it stays.
#[test]
fn the_snapshot_that_dates_the_files_is_kept() {
    let p = PROVIDERS[0];
    let r = watched("dated", p);
    make_old(&r, p);
    let (a, b) = (fs::read(r.p("in/a.ndb")).unwrap(), fs::read(r.p("in/b.ndb")).unwrap());
    next(&r, p, 1);
    r.w("in/a.ndb", &a);
    r.w("in/b.ndb", &b);
    assert_eq!(code(&update(&r, p, false)), ("updated", None));
    for _ in 0..3 {
        r.compile();
    }
    assert!(entries(&r, &format!("var/lib/imvscan/feeds/{p}/handoff")).contains(&OLD.to_string()));
}

/// ADR-034: the view says what arrived, what is in use and what to do; it never takes one for the other.
#[test]
fn the_status_view_shows_each_file_and_each_failure() {
    let r = watched("feeds-status", "securiteinfo");
    let one = |r: &Root| r.json(&["feeds", "status", "securiteinfo", "--json"], 0)["providers"][0].clone();
    let db = |p: &Value, f: &str| p["databases"].as_array().unwrap().iter().find(|d| d["file"] == f).unwrap().clone();
    let p = one(&r);
    assert_eq!(
        (p["download"].as_str(), p["overdue"].as_bool(), p["generation"].as_str()),
        (Some("NEVER"), Some(false), Some("000001")),
        "{p}"
    );
    r.w("in/securiteinfo.pdb", "R:x\n");
    r.w("in/own-name.ndb", rule("Extra", "extra-marker"));
    r.w("in/spam_marketing.ndb", rule("Spam", "spam-marker"));
    let pua = "securiteinfo-pua-app-and-vulnerabilities.ndb";
    r.w(&format!("in/{pua}"), rule("Pua", "pua-marker"));
    assert_eq!(update(&r, "securiteinfo", false).outcome, "updated");
    let p = one(&r);
    // The class is that of the reports. A file without a known one is for malware; a list of exclusions has none.
    let class = |f: &str| db(&p, f)["class"].as_str().map(str::to_string);
    assert_eq!(
        ["own-name.ndb", "securiteinfo.hdb", "spam_marketing.ndb", pua, "securiteinfo.ign2"].map(class),
        [Some("malware"), Some("malware"), Some("spam"), Some("pua_or_vulnerability"), None].map(|c| c.map(str::to_string))
    );
    // Rules in use keep the class that they were compiled with, here as in a scan.
    let definition = r.p("usr/share/imvscan/feeds/securiteinfo.toml");
    let text = fs::read_to_string(&definition).unwrap();
    r.w("usr/share/imvscan/feeds/securiteinfo.toml", text.replace("pua_or_vulnerability", "pua"));
    assert_eq!(db(&one(&r), pua)["class"], "pua_or_vulnerability");
    r.w("usr/share/imvscan/feeds/securiteinfo.toml", text);
    assert_eq!((p["download"].as_str(), p["days_since_success"].as_u64(), p["error"].is_null()), (Some("OK"), Some(0), true), "{p}");
    let state = |f: &str| {
        let d = db(&p, f);
        ["supported", "selected", "imported", "active"].map(|k| d[k].as_bool().unwrap())
    };
    assert_eq!(state("own-name.ndb"), [true, true, true, true]);
    let d = db(&p, "own-name.ndb");
    assert_eq!((d["known_from"].as_str(), d["rules_active"].as_u64(), d["size"].as_u64().unwrap() > 0), (Some("download"), Some(1), true));
    assert!(db(&p, "securiteinfo.hdb")["rules_active"].is_null(), "unknown is not zero");
    // Left out by choice: it came, and is not active, and that is no failure.
    assert_eq!(state("spam_marketing.ndb"), [true, false, true, false]);
    assert!(p["databases"].as_array().unwrap().iter().all(|d| d["error"].is_null()));
    assert!(p["last_scan"]["generation"] == "000001" && p["rules"]["active"].as_u64().unwrap() > 0, "{p}");
    r.w("t/x", "extra-marker");
    r.scan("t", 1);
    assert_eq!(one(&r)["last_scan"]["used_these_rules"], true);

    r.w("in/own-name.ndb", "damaged\n");
    assert_eq!(update(&r, "securiteinfo", false).reason, Some("database_lost"));
    let (c, text, _) = r.cmd(&["feeds", "status", "--format", "human"], None);
    assert_eq!(c, 0);
    for part in ["securiteinfo          FAILED", "no usable rule", "Last successful update: 2", "Leave the file out"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let (_, text, _) = r.cmd(&["feeds", "status", "securiteinfo", "--format", "human"], None);
    assert!(text.contains("used rules of this provider") && text.contains("unsupported") && text.contains("generation 0"), "{text}");
    let other = format!(
        "Not malware, listed as other findings: spam_marketing.ndb (spam), {pua} (possibly unwanted program or vulnerable version)\n"
    );
    assert!(text.contains(&other), "{text}");
    let health = |r: &Root| {
        let v: Value = serde_json::from_str(&r.cmd(&["report", "health", "--json"], None).1).unwrap();
        let l = v["checks"].as_array().unwrap();
        l.iter().filter(|c| c["check"] == "provider_updates").map(|c| c["detail"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };
    assert!(health(&r).iter().any(|t| t.contains("securiteinfo") && t.contains("0 days ago")), "{:?}", health(&r));
    r.w("in/own-name.ndb", rule("Extra", "extra-marker"));
    assert_eq!(update(&r, "securiteinfo", false).outcome, "unchanged");
    assert_eq!(health(&r), Vec::<String>::new());

    // Seven days without a success are said, six are not.
    let age = |days: i64| {
        let c = rusqlite::Connection::open(r.p("var/lib/imvscan/db/state.sqlite")).unwrap();
        let at = imvscan::platform::rfc3339_utc(std::time::SystemTime::now() - Duration::from_secs(days as u64 * 86_400 + 60));
        c.execute("UPDATE feed_updates SET started_at = ?1, completed_at = ?1", [at]).unwrap();
    };
    age(6);
    assert_eq!((one(&r)["overdue"].clone(), health(&r).len()), (false.into(), 0));
    age(7);
    assert_eq!((one(&r)["overdue"].clone(), health(&r).len()), (true.into(), 1));
    assert_eq!(r.cmd(&["feeds", "status", "nobody"], None).0, 3);

    r.w("etc/imvscan/feeds.d/securiteinfo.toml", "[feed]\nenabled = false\n");
    r.compile();
    r.scan("t", 0);
    let p = one(&r);
    assert_eq!(
        (p["download"].as_str(), p["generation"].is_null(), p["last_scan"]["used_these_rules"].as_bool()),
        (Some("OFF"), true, Some(false))
    );
    assert_eq!(health(&r), Vec::<String>::new());
}

/// A scan that runs while an update puts other rules into use ends with the rules that it has loaded.
#[test]
fn a_running_scan_keeps_its_rules_while_an_update_activates_others() {
    for provider in PROVIDERS {
        let r = watched("scan-and-update", provider);
        let child = {
            let _starting = FORK.read().unwrap_or_else(|e| e.into_inner());
            let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
            c.env("IMVSCAN_FAULT", "delay:worker").arg("--root").arg(&*r.0).args([
                "scan",
                "--all",
                "--full",
                "--format",
                "json",
                &r.s("t"),
            ]);
            c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
        };
        let db = Paths::resolve(Some(&r.0), false).unwrap().db_file();
        while Db::open_read(&db).unwrap().running_scans().unwrap().is_empty() {
            std::thread::sleep(Duration::from_millis(5));
        }
        r.w("in/a.ndb", (0..9).map(|i| rule(&format!("N{i}"), &format!("marker-a{i}"))).collect::<String>());
        assert_eq!(update(&r, provider, false).outcome, "updated");
        assert_eq!(r.current(), "000002");
        let v: Value = serde_json::from_slice(&child.wait_with_output().unwrap().stdout).unwrap();
        assert_eq!((v["signatures"]["generation"].as_str(), names(&v)), (Some("000001"), vec!["A0".to_string()]));
        assert_eq!(names(&r.scan("t", 1)), ["N0"]);
    }
}
