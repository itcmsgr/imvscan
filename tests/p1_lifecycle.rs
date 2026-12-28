// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Feed registry and generation lifecycle tests in portable mode
// Implements: AC-03, SEC-004, SEC-012, ADR-042
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — lifecycle and fault-injection test implementation
// Assisted-by: Claude Code (Anthropic) — verify-then-swap regression tests
// =============================================================================
//! Feed registry + generation lifecycle (AC-03, SEC-004, SEC-012). Portable mode, synthetic data.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    fn run(&self, args: &[&str]) -> (i32, Value, String) {
        self.run_env(args, ("IMVSCAN_TEST", "1"))
    }
    fn run_env(&self, args: &[&str], env: (&str, &str)) -> (i32, Value, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env(env.0, env.1)
            .arg("--root")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap();
        (o.status.code().unwrap_or(-1), serde_json::from_slice(&o.stdout).unwrap_or(Value::Null), String::from_utf8_lossy(&o.stderr).into())
    }
    fn text(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
            .env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .arg("--root")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn scan(&self, extra: &[&str]) -> (i32, Value, String) {
        let tree = self.p("tree");
        let mut a = vec!["scan", "--all"];
        a.extend_from_slice(extra);
        a.push(tree.to_str().unwrap());
        self.run(&a)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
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

fn authorize(r: &Root, expires: &str) {
    r.w(
        "etc/imvscan/feeds.d/synth-test.toml",
        format!(
            "[feed]\nenabled = true\n[authorization]\nstatus = \"evaluation\"\nreference = \"TEST-EVAL-0001\"\nexpires = \"{expires}\"\nlocal_compilation = true\n"
        )
        .as_bytes(),
    );
}

fn setup(r: &Root) {
    r.w("usr/share/imvscan/feeds/synth-test.toml", SYNTH_DEF.as_bytes());
    r.w("incoming/synth.ndb", format!("Synth.Feed.1:0:*:{}\n", hex(b"SYNTH-FEED-MARKER")).as_bytes());
    r.w("incoming/notes.txt", b"not a signature");
    r.w("etc/imvscan/rules.d/local.ndb", format!("Local.Rule.1:0:*:{}\n", hex(b"LOCAL-RULE-MARKER")).as_bytes());
    r.w("tree/a.txt", b"..SYNTH-FEED-MARKER..");
    r.w("tree/b.txt", b"..LOCAL-RULE-MARKER..");
    r.w("tree/c.txt", b"clean");
}

#[test]
fn shipped_provider_definitions_load_and_only_the_bundled_ones_are_eligible() {
    let r = Root::new("shipped");
    let share = r.p("usr/share/imvscan/feeds");
    fs::create_dir_all(&share).unwrap();
    for e in fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("data/feeds")).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), share.join(e.file_name())).unwrap();
    }
    let (code, v, err) = r.run(&["feeds", "list"]);
    assert_eq!(code, 0, "{err}");
    let ps = v["providers"].as_array().unwrap();
    assert_eq!(ps.len(), 13);
    for p in ps {
        let bundled = SOURCES.contains(&p["id"].as_str().unwrap());
        assert_eq!(p["eligible"], bundled, "{}", p["id"]);
        assert_eq!(p["local_compilation_permitted"], bundled, "{}", p["id"]);
    }
    let si = ps.iter().find(|p| p["id"] == "securiteinfo").unwrap();
    assert_eq!(si["formats_supported"], serde_json::json!(["hdb", "ndb", "ign2", "yara"]));
    assert_eq!(si["exclusion_scope"], "provider");
    assert_eq!(si["credential"], "missing");
}

#[test]
fn import_requires_eligibility_then_compile_activate_scan() {
    let r = Root::new("happy");
    setup(&r);
    let incoming = r.p("incoming");
    let (code, _, err) = r.run(&["feeds", "import", "synth-test", incoming.to_str().unwrap()]);
    assert_eq!(code, 3);
    // One reason: what follows from the missing file is not listed as if it were another.
    assert!(err.contains("not enabled by administrator: there is no settings file") && err.contains("feeds.d/synth-test.toml"), "{err}");
    assert!(!err.contains("authorization") && !err.contains("compilation"), "{err}");

    authorize(&r, "2099-12-31");
    let (code, v, err) = r.run(&["feeds", "import", "synth-test", incoming.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(v["files"].as_array().unwrap().len(), 1);
    assert_eq!(v["skipped"][0], "notes.txt");
    let snap = r.p("var/lib/imvscan/feeds/synth-test/handoff").join(v["id"].as_str().unwrap());
    assert_eq!(fs::metadata(snap.join("synth.ndb")).unwrap().permissions().mode() & 0o777, 0o440, "published snapshot is read-only");

    let (code, v, err) = r.run(&["signatures", "compile"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(v["generation"], "000001");
    assert_eq!(v["activated"], true);
    assert_eq!(v["by_provider"]["synth-test"]["rules_active"], 1);
    assert_eq!(v["by_provider"]["local"]["rules_active"], 1);

    let (code, v, _) = r.scan(&[]);
    assert_eq!(code, 1);
    assert_eq!(v["options"]["generation"], "000001");
    assert_eq!(v["counts"]["detections_by_provider"]["synth-test"], 1);
    assert_eq!(v["counts"]["detections_by_provider"]["local"], 1);
}

#[test]
fn tampered_handoff_is_refused_and_current_is_kept() {
    let r = Root::new("tamper");
    setup(&r);
    authorize(&r, "2099-12-31");
    let incoming = r.p("incoming");
    let (_, v, _) = r.run(&["feeds", "import", "synth-test", incoming.to_str().unwrap()]);
    let snap = r.p("var/lib/imvscan/feeds/synth-test/handoff").join(v["id"].as_str().unwrap());
    assert_eq!(r.run(&["signatures", "compile"]).0, 0);
    // An updater-side change after publication (simulated by an owner chmod + rewrite).
    fs::set_permissions(&snap, fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(snap.join("synth.ndb"), fs::Permissions::from_mode(0o640)).unwrap();
    fs::write(snap.join("synth.ndb"), format!("Evil:0:*:{}\n", hex(b"clean")).as_bytes()).unwrap();
    let (code, _, err) = r.run(&["signatures", "compile"]);
    assert_eq!(code, 3);
    assert!(err.contains("does not match its recorded digest"), "{err}");
    let (_, st, _) = r.run(&["signatures", "status"]);
    assert_eq!(st["current"], "000001");
    assert_eq!(st["generations"], serde_json::json!(["000001"]));
    assert!(fs::read_dir(r.p("var/lib/imvscan/signatures/staging")).unwrap().next().is_none(), "failed staging removed");
}

#[test]
fn corrupt_generation_refused_rollback_and_pinning() {
    let r = Root::new("corrupt");
    setup(&r);
    assert_eq!(r.run(&["signatures", "compile"]).0, 0); // 000001: local only
    r.w("etc/imvscan/rules.d/second.ndb", format!("Local.Rule.2:0:*:{}\n", hex(b"clean")).as_bytes());
    assert_eq!(r.run(&["signatures", "compile"]).0, 0); // 000002: + Local.Rule.2
    let (code, v, _) = r.scan(&[]);
    assert_eq!(code, 1);
    assert_eq!(v["options"]["generation"], "000002");
    // Pinned scan uses the older generation.
    let (_, v, _) = r.scan(&["--generation", "000001"]);
    assert_eq!(v["options"]["generation"], "000001");
    assert_eq!(v["rules"]["pattern_rules"], 1);
    // Corrupt the active generation: scans and verification refuse; no silent fallback.
    let f = r.p("var/lib/imvscan/signatures/generations/000002/sources/local/second.ndb");
    fs::set_permissions(f.parent().unwrap(), fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
    fs::write(&f, b"X:0:*:41424344\n").unwrap();
    let (code, _, err) = r.scan(&[]);
    assert_eq!(code, 3);
    assert!(err.contains("corrupt"), "{err}");
    assert_eq!(r.run(&["signatures", "verify"]).0, 3);
    // Activation of the corrupt generation is refused; rollback to 000001 works.
    assert_eq!(r.run(&["signatures", "activate", "000002"]).0, 3);
    assert_eq!(r.run(&["signatures", "activate", "000001"]).0, 0);
    let (code, v, _) = r.scan(&[]);
    assert_eq!(code, 1);
    assert_eq!(v["options"]["generation"], "000001");
}

#[cfg(debug_assertions)]
#[test]
fn crash_during_compile_keeps_previous_generation() {
    let r = Root::new("crash");
    setup(&r);
    assert_eq!(r.run(&["signatures", "compile"]).0, 0); // 000001
    // Crash before publication: staging left behind, current unchanged.
    let (code, _, err) = r.run_env(&["signatures", "compile"], ("IMVSCAN_FAULT", "compile_before_publish"));
    assert_eq!(code, 4, "{err}");
    let (_, st, _) = r.run(&["signatures", "status"]);
    assert_eq!(st["current"], "000001");
    assert_eq!(st["generations"], serde_json::json!(["000001"]));
    // Crash after publication, before activation: new generation exists but is not active.
    let (code, _, _) = r.run_env(&["signatures", "compile"], ("IMVSCAN_FAULT", "compile_before_activate"));
    assert_eq!(code, 4);
    let (_, st, _) = r.run(&["signatures", "status"]);
    assert_eq!(st["current"], "000001");
    assert_eq!(st["generations"], serde_json::json!(["000001", "000002"]));
    assert_eq!(r.run(&["signatures", "verify", "000002"]).0, 0);
    // Next compile cleans stale staging and succeeds.
    let (code, v, _) = r.run(&["signatures", "compile"]);
    assert_eq!(code, 0);
    assert_eq!(v["generation"], "000003");
    assert!(fs::read_dir(r.p("var/lib/imvscan/signatures/staging")).unwrap().next().is_none());
}

#[test]
fn expired_authorization_excludes_provider_and_empty_compile_refused() {
    let r = Root::new("expired");
    setup(&r);
    authorize(&r, "2099-12-31");
    let incoming = r.p("incoming");
    assert_eq!(r.run(&["feeds", "import", "synth-test", incoming.to_str().unwrap()]).0, 0);
    authorize(&r, "2020-01-01");
    let (code, v, _) = r.run(&["signatures", "compile"]);
    assert_eq!(code, 0);
    assert_eq!(v["excluded_providers"][0]["provider"], "synth-test");
    assert!(v["excluded_providers"][0]["reasons"][0].as_str().unwrap().contains("expired"));
    assert!(v["by_provider"].get("synth-test").is_none());
    // No eligible provider and only a deferred-format local file: nothing executable → refused.
    fs::remove_file(r.p("etc/imvscan/rules.d/local.ndb")).unwrap();
    r.w("etc/imvscan/rules.d/only.ign2", b"Some.Sig\n");
    let (code, _, err) = r.run(&["signatures", "compile"]);
    assert_eq!(code, 3);
    assert!(err.contains("no executable rule"), "{err}");
    assert_eq!(r.run(&["signatures", "status"]).1["current"], "000001");
}

#[test]
fn no_generation_is_a_config_error_and_registry_is_strict() {
    let r = Root::new("strict");
    r.w("tree/x", b"x");
    let (code, _, err) = r.scan(&[]);
    assert_eq!(code, 3);
    assert!(err.contains("there are no active rules"), "{err}");
    r.w("usr/share/imvscan/feeds/synth-test.toml", (SYNTH_DEF.to_string() + "\n[extra]\nunknown = 1\n").as_bytes());
    let (code, _, err) = r.run(&["feeds", "list"]);
    assert_eq!(code, 3, "unknown keys are rejected: {err}");
    r.w("usr/share/imvscan/feeds/synth-test.toml", SYNTH_DEF.as_bytes());
    r.w("etc/imvscan/feeds.d/ghost.toml", b"[feed]\nenabled = true\n");
    // Settings without a definition are named, and concern no other provider.
    let (code, _, err) = r.run(&["feeds", "list"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("ghost is left out: no definition of this provider") && err.contains("feeds.d/ghost.toml"), "{err}");
}

#[test]
fn concurrent_compile_is_refused_by_lock() {
    use std::os::fd::AsFd;
    let r = Root::new("lock");
    setup(&r);
    let lp = r.p("run/imvscan/locks/signatures.lock");
    fs::create_dir_all(lp.parent().unwrap()).unwrap();
    let f = fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lp).unwrap();
    rustix::fs::flock(f.as_fd(), rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let (code, _, err) = r.run(&["signatures", "compile"]);
    assert_eq!(code, 3);
    assert!(err.contains("in progress"), "{err}");
    assert_eq!(r.run(&["signatures", "activate", "000001"]).0, 3);
    drop(f);
    assert_eq!(r.run(&["signatures", "compile"]).0, 0);
}

/// The bundled rule sources: one directory and one provider definition each.
const SOURCES: [&str; 5] = ["bartblaze-yara", "eset-malware-ioc", "reversinglabs-yara", "signature-base", "stratosphere-yara"];

fn bundle_dir(src: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("data/signatures").join(src)
}

/// Root with the shipped provider definitions and the bundled rules, as a package installs them.
fn day0(tag: &str) -> Root {
    let r = Root::new(tag);
    let mut dirs = vec![(Path::new(env!("CARGO_MANIFEST_DIR")).join("data/feeds"), r.p("usr/share/imvscan/feeds"))];
    dirs.extend(SOURCES.iter().map(|s| (bundle_dir(s), r.p("usr/share/imvscan/signatures").join(s))));
    for (from, to) in dirs {
        fs::create_dir_all(&to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
    r.w("tree/shell.php", b"<?php eval(gzinflate(base64_decode($_POST[\"x\"]))); ?>\n");
    r.w("tree/clean.txt", b"plain text\n");
    r
}

#[test]
fn bundled_rules_detect_on_the_first_scan_and_name_the_author() {
    let r = day0("day0");
    let (code, v, err) = r.scan(&["--format", "json"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("first use"), "{err}");
    let f = v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with("shell.php")).unwrap();
    for x in f["findings"].as_array().unwrap() {
        assert_eq!(x["provider"], "signature-base");
        assert!(!x["author"].as_str().unwrap().is_empty());
    }
    // The design target for the default settings with the bundled rules (OD-V030-05): what the scan used and what it can need.
    let target = imvscan::scanjob::MEMORY_TARGET_MIB << 20;
    let used = v["metrics"]["peak_rss_bytes"].as_u64().unwrap();
    let g = r.p("var/lib/imvscan/signatures/generations/000001/manifest.json");
    let rules = serde_json::from_slice::<Value>(&fs::read(g).unwrap()).unwrap()["load_peak_rss_bytes"].as_u64().unwrap();
    let c = imvscan::config::Config::default().scan;
    let need = imvscan::scanjob::memory_need(rules, c.workers, c.max_body_size, true);
    eprintln!("memory: used {} MiB, can need {} MiB", used >> 20, need >> 20);
    assert!(rules > 0 && used <= target && need <= target, "used {used}, can need {need}, target {target}");
    let clean = v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with("clean.txt")).unwrap();
    assert!(clean["findings"].as_array().is_none_or(|x| x.is_empty()));
    // The second scan answers from the cache: the author is still there.
    let (code, v, err) = r.scan(&["--format", "json"]);
    assert_eq!(code, 1);
    assert!(!err.contains("first use"), "{err}");
    assert!(v.to_string().contains("\"author\""));
    // Every declared rule is executable: none unsupported or invalid.
    assert_eq!((&v["rules"]["unsupported"], &v["rules"]["invalid"]), (&0.into(), &0.into()));
}

#[test]
fn compile_if_needed_is_idempotent_and_follows_the_package() {
    let r = day0("ifneeded");
    let (code, v, err) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["activated"]), (0, &Value::Bool(true)), "{err}");
    let (code, v, _) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["needed"]), (0, &Value::Bool(false)));
    assert_eq!(r.run(&["signatures", "status"]).1["current"], "000001");
    // A package upgrade with another revision: a new generation.
    let m = r.p("usr/share/imvscan/signatures/signature-base/manifest.json");
    let mut j: Value = serde_json::from_slice(&fs::read(&m).unwrap()).unwrap();
    j["id"] = "bundled-20991231-000000000000".into();
    j["imported_at"] = "2099-12-31T00:00:00Z".into();
    fs::write(&m, j.to_string()).unwrap();
    let (code, v, err) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["activated"]), (0, &Value::Bool(true)), "{err}");
    assert_eq!(r.run(&["signatures", "status"]).1["current"], "000002");
    // The administrator goes back: the package scripts do not override that, and write nothing.
    assert_eq!(r.run(&["signatures", "rollback"]).0, 0);
    let metrics = || {
        fs::read_dir(r.p("var/lib/imvscan/metrics"))
            .map_or(vec![], |d| d.map(|e| e.unwrap().metadata().unwrap().modified().unwrap()).collect())
    };
    let before = metrics();
    let (code, v, _) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["needed"]), (0, &Value::Bool(false)));
    assert_eq!(r.run(&["signatures", "status"]).1["current"], "000001");
    assert_eq!(metrics(), before, "a run that changes nothing writes nothing");
}

/// Make generation `id` look compiled by program version `v`.
fn compiled_by(r: &Root, id: &str, v: &str) {
    let d = r.p(&format!("var/lib/imvscan/signatures/generations/{id}"));
    let f = d.join("manifest.json");
    fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
    let mut j: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
    j["engine_version"] = v.into();
    fs::write(&f, j.to_string()).unwrap();
}

/// After an upgrade of the program the recorded counts are those of another version: the package
/// scripts compile again, a generation chosen by the administrator stays, and its counts say whose
/// they are.
#[test]
fn another_program_version_compiles_again_and_an_administrators_choice_stays() {
    let r = day0("engine");
    assert_eq!(r.run(&["signatures", "compile", "--if-needed"]).0, 0);
    compiled_by(&r, "000001", "0.1.0");
    let label = |want: bool| {
        let (code, text, err) = r.text(&["report", "feeds"]);
        assert_eq!((code, text.contains("counted by version 0.1.0")), (0, want), "{text} {err}");
        let v = r.run(&["report", "feeds", "--json"]).1;
        assert_eq!((&v["compiled_by_this_version"], &v["program_version"]), (&Value::Bool(!want), &env!("CARGO_PKG_VERSION").into()));
        assert_eq!(r.text(&["doctor"]).1.contains("counted by version 0.1.0"), want);
    };
    label(true);
    let (code, v, err) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["activated"], &v["generation"]), (0, &Value::Bool(true), &"000002".into()), "{err}");
    label(false);
    assert_eq!(r.run(&["signatures", "compile", "--if-needed"]).1["needed"], Value::Bool(false));
    // The administrator goes back to the generation of the earlier version.
    assert_eq!(r.run(&["signatures", "rollback"]).0, 0);
    assert_eq!(r.run(&["signatures", "compile", "--if-needed"]).1["needed"], Value::Bool(false));
    let (_, _, err) = r.scan(&[]);
    assert!(!err.contains("first use"), "{err}");
    assert_eq!(r.run(&["signatures", "status"]).1["current"], "000001");
    label(true);
}

/// Without a package script (portable archive, per-user state) the first scan does it.
#[test]
fn the_first_scan_of_another_program_version_compiles_again() {
    let r = day0("enginescan");
    assert_eq!(r.scan(&[]).0, 1);
    compiled_by(&r, "000001", "0.1.0");
    let (code, _, err) = r.scan(&[]);
    assert_eq!(code, 1);
    assert!(err.contains("first use of this version") && err.contains("generation 000002"), "{err}");
    let (code, _, err) = r.scan(&[]);
    assert!(code == 1 && !err.contains("first use"), "{err}");
}

/// What another program version compiles on its own keeps the administrator's rules as they were
/// last compiled: an edit in `rules.d` waits for `signatures compile`, and that is said.
#[test]
fn an_automatic_compile_does_not_activate_edited_own_rules() {
    let rule = |name: &str| format!("rule {name} {{ strings: $a = \"{name} marker\" condition: $a }}\n");
    for scan in [true, false] {
        let r = day0("ownedit");
        // One bundled file is enough here.
        let m = r.p("usr/share/imvscan/signatures/signature-base/manifest.json");
        let mut j: Value = serde_json::from_slice(&fs::read(&m).unwrap()).unwrap();
        j["files"].as_array_mut().unwrap().retain(|f| f["name"] == "webshell_regeorg.yar");
        fs::write(&m, j.to_string()).unwrap();
        r.w("tree/own.txt", b"own_first marker, own_second marker\n");
        r.w("etc/imvscan/rules.d/own.yar", rule("own_first").as_bytes());
        // No generation yet: the own rules are compiled with the others, and named.
        let auto = |pending: bool| {
            if scan {
                let (code, _, err) = r.scan(&[]);
                assert_eq!((code, err.contains("signatures compile")), (1, pending), "{err}");
                err
            } else {
                let (code, v, err) = r.run(&["signatures", "compile", "--if-needed"]);
                assert_eq!((code, &v["activated"], &v["own_rules_not_compiled"]), (0, &true.into(), &pending.into()), "{v} {err}");
                String::new()
            }
        };
        let err = auto(false);
        assert!(!scan || err.contains("own rules"), "{err}");
        let own = |id: &str| fs::read_to_string(r.p(&format!("var/lib/imvscan/signatures/generations/{id}/sources/local/own.yar"))).ok();
        assert_eq!(own("000001"), Some(rule("own_first")));
        let found = |name: &str| r.scan(&["--format", "json"]).1.to_string().contains(&format!("\"rule_name\":\"{name}\""));

        // Nothing edited: nothing to say.
        compiled_by(&r, "000001", "0.1.0");
        auto(false);
        // Edited, a file added, the file deleted: the compiled rules stay each time.
        let mut last = 2;
        for edit in 0..3 {
            match edit {
                0 => drop(r.w("etc/imvscan/rules.d/own.yar", rule("own_second").as_bytes())),
                1 => {
                    r.w("etc/imvscan/rules.d/own.yar", rule("own_first").as_bytes());
                    r.w("etc/imvscan/rules.d/more.yar", rule("own_second").as_bytes());
                }
                _ => {
                    fs::remove_file(r.p("etc/imvscan/rules.d/own.yar")).unwrap();
                    fs::remove_file(r.p("etc/imvscan/rules.d/more.yar")).unwrap();
                }
            }
            compiled_by(&r, &format!("{last:06}"), "0.1.0");
            auto(true);
            last += 1;
            assert_eq!(own(&format!("{last:06}")), Some(rule("own_first")), "edit {edit}");
            assert!(found("own_first") && !found("own_second"), "edit {edit}");
        }
        // The administrator compiles: now rules.d counts.
        r.w("etc/imvscan/rules.d/own.yar", rule("own_second").as_bytes());
        assert_eq!(r.run(&["signatures", "compile"]).0, 0);
        assert!(found("own_second") && !found("own_first"));
        // An altered copy in the active generation is refused, not compiled again.
        let g = format!("{:06}", last + 1);
        compiled_by(&r, &g, "0.1.0");
        let f = r.p(&format!("var/lib/imvscan/signatures/generations/{g}/sources/local/own.yar"));
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        fs::write(&f, rule("own_other")).unwrap();
        assert_ne!(r.run(&["signatures", "compile", "--if-needed"]).0, 0);
        assert_eq!(r.scan(&[]).0, 3);
    }
}

/// Before the first scan nothing is broken: exit 0, the state and the next command. Everything that is
/// really missing or damaged stays a failure, also on a system that never ran a scan.
#[test]
fn doctor_tells_a_first_start_from_a_damaged_installation() {
    let doctor = |r: &Root| {
        let (c, v, e) = r.run(&["doctor", "--json"]);
        assert!(v.is_object(), "{e}");
        (c, v["state"].as_str().unwrap().to_string(), v)
    };
    let level = |v: &Value, name: &str| {
        let ck = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == name);
        ck.unwrap_or_else(|| panic!("{name}: {v:#}"))["level"].as_str().unwrap().to_string()
    };
    let r = day0("dr-first");
    let (c, state, v) = doctor(&r);
    assert_eq!((c, state.as_str(), v["status"].as_str()), (0, "INITIALIZATION_REQUIRED", Some("ok")), "{v:#}");
    assert_eq!(v["next_step"], "imvscan scan <directory>");
    // The program of this test is not at the place of a package; nothing is claimed about its files.
    let files = v["checks"].as_array().unwrap().iter().find(|c| c["check"] == "package_files").unwrap();
    assert!(files["level"] == "info" && files["detail"].as_str().unwrap().starts_with("NOT APPLICABLE: "), "{files}");
    assert!(v["checks"].as_array().unwrap().iter().all(|c| c["level"] == "ok" || c["level"] == "info"), "{v:#}");
    assert!(!r.p("var").exists(), "doctor created something");
    let (_, text, _) = r.text(&["doctor"]);
    assert!(
        text.contains("\nDoctor     : INITIALIZATION REQUIRED (nothing is broken")
            && text.contains("\nNext step  : ")
            && text.contains(" scan <directory>"),
        "{text}"
    );
    // Monitoring still sees that nothing was scanned.
    assert_eq!(r.run(&["report", "health", "--json"]).0, 3);

    // The rules are active, as after a package installation, and no scan has run.
    assert_eq!(r.run(&["signatures", "compile", "--if-needed"]).0, 0);
    let (c, state, v) = doctor(&r);
    assert_eq!((c, state.as_str(), level(&v, "signature_generation").as_str()), (0, "INITIALIZATION_REQUIRED", "info"), "{v:#}");
    // The activation is gone although generations are there: that is damage, not a first start.
    let current = r.p("var/lib/imvscan/signatures/current");
    let to = fs::read_link(&current).unwrap();
    fs::remove_file(&current).unwrap();
    let (c, state, v) = doctor(&r);
    assert_eq!((c, state.as_str(), level(&v, "signature_generation").as_str()), (3, "FAILURE", "fail"), "{v:#}");
    std::os::unix::fs::symlink(to, &current).unwrap();

    // After the first scan: ready, whatever it found.
    assert_eq!(r.scan(&[]).0, 1);
    let (c, state, v) = doctor(&r);
    assert_eq!((c, state.as_str()), (0, "READY"), "{v:#}");
    // Records that existed and are gone from the list: the counters know that scans ran.
    let db = r.p("var/lib/imvscan/db/state.sqlite");
    rusqlite::Connection::open(&db).unwrap().execute("DELETE FROM scans", []).unwrap();
    let (c, state, v) = doctor(&r);
    assert_eq!((c, state.as_str(), level(&v, "last_scan").as_str()), (0, "WARNING", "warn"), "{v:#}");

    // Never scanned, and the first scan would be refused.
    let r = day0("dr-altered");
    let rule = fs::read_dir(r.p("usr/share/imvscan/signatures/signature-base")).unwrap().map(|e| e.unwrap().path());
    let rule = rule.filter(|p| p.extension().is_some_and(|x| x == "yar")).min().unwrap();
    let mut b = fs::read(&rule).unwrap();
    b.push(b' ');
    fs::write(&rule, b).unwrap();
    assert_eq!(r.scan(&[]).0, 3, "test premise");
    let (c, state, v) = doctor(&r);
    assert_eq!((c, state.as_str(), level(&v, "signature_generation").as_str()), (3, "FAILURE", "fail"), "{v:#}");
    let r = day0("dr-norules");
    fs::remove_dir_all(r.p("usr/share/imvscan/signatures")).unwrap();
    let (c, state, _) = doctor(&r);
    assert_eq!((c, state.as_str()), (3, "FAILURE"));
    // Another failure keeps the state a failure.
    let r = day0("dr-config");
    r.w("etc/imvscan/imvscan.toml", b"[scan]\nno_such_key = 1\n");
    let (c, state, _) = doctor(&r);
    assert_eq!((c, state.as_str()), (3, "FAILURE"));
}

#[test]
fn altered_bundled_rule_is_refused() {
    let r = day0("tamper");
    let f = r.p("usr/share/imvscan/signatures/signature-base/webshell_regeorg.yar");
    let mut b = fs::read(&f).unwrap();
    b.extend_from_slice(b"\n// changed\n");
    fs::write(&f, b).unwrap();
    let (code, _, err) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_ne!(code, 0);
    assert!(err.contains("webshell_regeorg.yar"), "{err}");
    let (code, _, err) = r.scan(&[]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("could not be prepared"), "{err}");
}

#[test]
fn administrator_can_turn_the_bundled_rules_off() {
    let r = day0("off");
    for s in SOURCES {
        r.w(&format!("etc/imvscan/feeds.d/{s}.toml"), b"[feed]\nenabled = false\n");
    }
    let (code, v, _) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["needed"]), (0, &Value::Bool(false)));
    let (code, _, err) = r.scan(&[]);
    assert_eq!(code, 3);
    assert!(err.contains("there are no active rules"), "{err}");
}

/// Harmless file that contains what the only rule of a rule file with byte patterns looks for:
/// an ELF signature and the patterns, zero for each wildcard. It is not a program.
fn bytes_of_patterns(rule: &str) -> Vec<u8> {
    let mut out = b"\x7fELF".to_vec();
    for block in rule.split("= {").skip(1) {
        for b in block.split('}').next().unwrap().split_whitespace() {
            out.push(if b == "??" { 0 } else { u8::from_str_radix(b, 16).unwrap() });
        }
    }
    out
}

#[test]
fn each_bundled_source_reports_under_its_own_name_and_is_switched_off_alone() {
    let r = day0("sources");
    let rule = fs::read_to_string(bundle_dir("reversinglabs-yara").join("Linux.Trojan.BiBiWiper.yara")).unwrap();
    r.w("tree/bartblaze-yara", b"GIF89a<?php echo 'synthetic test file, it does nothing'; ?>");
    r.w("tree/eset-malware-ioc", b"upgrade/vars.yaml MUTTER /tmp/.javaxxx");
    r.w("tree/reversinglabs-yara", &bytes_of_patterns(&rule));
    r.w("tree/stratosphere-yara", b"#casd3 ircflu execCmd.ExecCommand");
    fs::rename(r.p("tree/shell.php"), r.p("tree/signature-base")).unwrap();
    // {file name: providers of its findings}
    let scan = || {
        let (code, v, err) = r.scan(&["--format", "json"]);
        assert_eq!(code, 1, "{err}");
        let mut out = std::collections::BTreeMap::new();
        for f in v["files"].as_array().unwrap() {
            for x in f["findings"].as_array().into_iter().flatten() {
                assert!(!x["author"].as_str().unwrap().is_empty(), "{x}");
                let name = f["path"].as_str().unwrap().rsplit('/').next().unwrap().to_string();
                out.entry(name).or_insert_with(std::collections::BTreeSet::new).insert(x["provider"].as_str().unwrap().to_string());
            }
        }
        out
    };
    let expect = |off: &[&str]| {
        SOURCES
            .iter()
            .filter(|s| !off.contains(s))
            .map(|s| (s.to_string(), [s.to_string()].into()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(scan(), expect(&[]));
    // The largest source first; it then stays off, which keeps the other compilations short.
    let big = "signature-base";
    r.w(&format!("etc/imvscan/feeds.d/{big}.toml"), b"[feed]\nenabled = false\n");
    assert_eq!(r.run(&["signatures", "compile"]).0, 0);
    assert_eq!(scan(), expect(&[big]));
    for s in SOURCES.into_iter().filter(|s| *s != big) {
        let off = r.w(&format!("etc/imvscan/feeds.d/{s}.toml"), b"[feed]\nenabled = false\n");
        assert_eq!(r.run(&["signatures", "compile"]).0, 0);
        assert_eq!(scan(), expect(&[big, s]), "{s} is off, the others stay on");
        fs::remove_file(off).unwrap();
    }
}

#[test]
fn package_default_on_is_limited_to_bundled_free_providers() {
    let r = Root::new("defaulton");
    // A commercial definition that claims to be on stays off without the administrator.
    r.w("usr/share/imvscan/feeds/synth-test.toml", SYNTH_DEF.replace("[acquisition]\n", "[acquisition]\nenabled = true\n").as_bytes());
    let p = &r.run(&["feeds", "list"]).1["providers"][0];
    assert_eq!((&p["enabled"], &p["eligible"]), (&Value::Bool(false), &Value::Bool(false)));
}

#[test]
fn own_rule_files_are_named_as_such_and_a_changed_copy_is_scanned() {
    let r = day0("ownfiles");
    assert_eq!(r.run(&["signatures", "compile"]).0, 0);
    let rule = fs::read(r.p("usr/share/imvscan/signatures/signature-base/thor-webshells.yar")).unwrap();
    r.w("own/copy.yar", &rule);
    r.w("own/changed.yar", &[rule.as_slice(), b"\n"].concat());
    let own = r.p("own");
    let (code, v, err) = r.run(&["scan", "--all", "--format", "json", own.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    assert_eq!(v["counts"]["files_detected"], 1, "only the changed copy");
    assert_eq!(v["scope_coverage"]["policy_excluded_by_reason"]["own_rule_file"], 1);
    // Not a detection, but still a stored file: its copies are duplicates of each other.
    r.w("own/copy2.yar", &rule);
    let (_, v, err) = r.run(&["scan", "--duplicates", "--format", "json", own.to_str().unwrap()]);
    let d = &v["duplicates"];
    assert_eq!(
        (d["groups"].as_array().unwrap().len(), &d["redundant_copies"], &d["complete"]),
        (1, &1.into(), &true.into()),
        "{err} {d:#}"
    );
    // Taken from the bytes the scan read, not read again.
    assert_eq!((&d["reads"]["full_reads"], &d["reads"]["partial_reads"]), (&0.into(), &0.into()), "{d:#}");
    // The installed files and the generation: no match, all accounted for.
    for d in ["usr/share/imvscan/signatures", "var/lib/imvscan/signatures"] {
        let (code, v, err) = r.run(&["scan", "--all", "--format", "json", r.p(d).to_str().unwrap()]);
        assert_eq!((code, &v["counts"]["files_detected"]), (0, &0.into()), "{d}: {err}");
        assert!(v["scope_coverage"]["policy_excluded_by_reason"]["own_rule_file"].as_u64().unwrap() > 5);
    }
}

#[test]
fn the_rule_compiler_reads_every_declared_rule() {
    let count: u64 = SOURCES
        .iter()
        .map(|s| {
            let text = fs::read_to_string(bundle_dir(s).join("bundle.toml")).unwrap();
            text.lines().find_map(|l| l.strip_prefix("rule_count = ")).unwrap().trim().parse::<u64>().unwrap()
        })
        .sum();
    let r = day0("count");
    let (code, v, err) = r.scan(&["--format", "json"]);
    assert_eq!(code, 1, "{err}");
    assert_eq!(v["summary"]["rules_received"], count, "bundle.toml and the rule compiler agree");
    assert_eq!(v["summary"]["rules_not_executed"], 0);
}

/// How long a scan waits for the rules that another process prepares.
const WAIT: std::time::Duration = std::time::Duration::from_secs(120);
const STILL_PREPARING: &str = "another iMVScan process is still preparing the rules; this scan did not start and has no result. Wait until that process has finished, then scan again";

/// One scan: exit code, time from its own start to its own end, stderr.
type Ended = (Option<i32>, std::time::Duration, String);

/// What several first scans at once may end with: every one has the rules. Only one that itself waited the
/// full time may have given up, and only with that message; and at least one has succeeded.
fn first_scans_ended_well(done: &[Ended]) -> Result<(), String> {
    for (code, took, e) in done {
        let gave_up = *code == Some(3) && *took >= WAIT && e.contains(STILL_PREPARING);
        if *code != Some(1) && !gave_up {
            return Err(format!("{code:?} after {took:?}: {e}"));
        }
    }
    if done.iter().any(|(c, ..)| *c == Some(1)) { Ok(()) } else { Err(format!("none succeeded: {done:?}")) }
}

#[test]
fn a_first_scan_may_give_up_only_after_the_full_wait_and_never_all_of_them() {
    let s = std::time::Duration::from_secs;
    let good = || (Some(1), s(5), String::new());
    let ended = |code, took, e: &str| (Some(code), s(took), e.to_string());
    assert!(first_scans_ended_well(&[good(), good(), good()]).is_ok());
    assert!(first_scans_ended_well(&[good(), ended(3, 121, STILL_PREPARING), good()]).is_ok());
    for bad in
        [ended(3, 119, STILL_PREPARING), ended(3, 5, "other"), ended(3, 121, "other"), ended(0, 5, ""), ended(4, 121, STILL_PREPARING)]
    {
        assert!(first_scans_ended_well(&[good(), bad.clone(), good()]).is_err(), "{bad:?}");
    }
    assert!(first_scans_ended_well(&[ended(3, 121, STILL_PREPARING), ended(3, 121, STILL_PREPARING)]).is_err());
    assert!(first_scans_ended_well(&[]).is_err());
}

#[test]
fn concurrent_first_scans_all_get_the_rules() {
    let r = day0("parallel");
    r.w("etc/imvscan/imvscan.toml", b"[limits]\ncoordination = \"none\"\n");
    let scan = || -> Ended {
        let t0 = std::time::Instant::now();
        let (code, _, e) = r.scan(&[]);
        (Some(code), t0.elapsed(), e)
    };
    let done: Vec<Ended> = std::thread::scope(|s| {
        let running = [s.spawn(scan), s.spawn(scan), s.spawn(scan)];
        running.into_iter().map(|t| t.join().unwrap()).collect()
    });
    first_scans_ended_well(&done).unwrap();
    assert_eq!(scan().0, Some(1), "repeated");
    assert_eq!(r.run(&["signatures", "status"]).1["generations"].as_array().unwrap().len(), 1);
}

/// The lock is held for longer than a scan waits. Without rules there is no scan: exit 3, no report, and a message
/// that names the right next step. With the rules of an earlier version the scan runs and says so.
#[test]
fn a_scan_that_waited_in_vain_for_the_rules_says_what_to_do() {
    let hold = |r: &Root| {
        fs::create_dir_all(r.p("run/imvscan/locks")).unwrap();
        let f = fs::File::options().create(true).append(true).open(r.p("run/imvscan/locks/signatures.lock")).unwrap();
        f.lock().unwrap();
        f
    };
    let scan = |r: &Root| r.text(&["scan", "--all", "--format", "human", r.p("tree").to_str().unwrap()]);
    let new = day0("held-new");
    let old = day0("held-old");
    assert_eq!(old.scan(&[]).0, 1);
    compiled_by(&old, "000001", "0.1.0");
    let held = [hold(&new), hold(&old)];
    let t0 = std::time::Instant::now();
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| scan(&new));
        let b = s.spawn(|| scan(&old));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(t0.elapsed() >= WAIT);
    let (code, out, err) = a;
    assert_eq!((code, out.as_str()), (3, ""), "{err}");
    assert!(err.contains(STILL_PREPARING) && !err.contains("signatures compile"), "{err}");
    let (code, out, err) = b;
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("this scan uses the rules that are active now") && out.contains("DETECTED"), "{err}");
    drop(held);
    assert_eq!(new.scan(&[]).0, 1, "after the other process has finished");
}

#[test]
fn interrupted_first_activation_is_completed_without_another_generation() {
    let r = day0("interrupted");
    let (code, _, _) = r.run_env(&["signatures", "compile", "--if-needed"], ("IMVSCAN_FAULT", "compile_before_activate"));
    assert_ne!(code, 0);
    assert_eq!(r.run(&["signatures", "status"]).1["current"], Value::Null);
    let (code, _, err) = r.scan(&[]);
    assert_eq!(code, 1, "{err}");
    let s = r.run(&["signatures", "status"]).1;
    assert_eq!((&s["current"], s["generations"].as_array().unwrap().len()), (&"000001".into(), 1));
}

#[test]
fn turning_the_bundled_rules_on_again_brings_them_back() {
    let r = day0("offon");
    assert_eq!(r.run(&["signatures", "compile", "--if-needed"]).0, 0);
    r.w("etc/imvscan/rules.d/local.ndb", format!("Local.Rule.1:0:*:{}\n", hex(b"LOCAL-RULE-MARKER")).as_bytes());
    let off = r.w("etc/imvscan/feeds.d/signature-base.toml", b"[feed]\nenabled = false\n");
    assert_eq!(r.run(&["signatures", "compile"]).0, 0);
    let (code, v, err) = r.scan(&[]);
    assert_eq!((code, &v["result"]), (1, &"SUSPICIOUS".into()), "{err}");
    assert_eq!(v["counts"]["files_detected"], 0, "the web shell is not matched while the rules are off");
    fs::remove_file(off).unwrap();
    let (code, v, err) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["activated"]), (0, &Value::Bool(true)), "{err}");
    let (code, v, _) = r.scan(&[]);
    assert_eq!((code, &v["result"]), (1, &"DETECTED".into()));
}

#[test]
fn import_into_the_bundled_provider_is_refused() {
    let r = day0("noimport");
    r.w("incoming/x.yar", b"rule x { condition: false }");
    let (code, _, err) = r.run(&["feeds", "import", "signature-base", r.p("incoming").to_str().unwrap()]);
    assert_eq!(code, 3);
    assert!(err.contains("part of the package"), "{err}");
}

#[test]
fn unknown_format_in_the_package_manifest_is_an_error_not_a_crash() {
    let r = day0("badformat");
    let d = r.p("usr/share/imvscan/signatures/signature-base");
    fs::copy(d.join("webshell_regeorg.yar"), d.join("x.txt")).unwrap();
    let m = fs::read_to_string(d.join("manifest.json")).unwrap().replace("webshell_regeorg.yar", "x.txt");
    fs::write(d.join("manifest.json"), m).unwrap();
    let (code, _, err) = r.run(&["signatures", "compile"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("unknown signature format"), "{err}");
}

// ---------------------------------------------------------------------------------------------
// Verify and use from the same descriptor (no reopen by name after a check)
// ---------------------------------------------------------------------------------------------

/// Wait until process `pid` holds `target` open (from `/proc/<pid>/fd`).
#[cfg(debug_assertions)]
fn wait_for_open_fd(pid: u32, target: &Path) {
    let target = fs::canonicalize(target).unwrap();
    let t0 = std::time::Instant::now();
    while t0.elapsed() < std::time::Duration::from_secs(20) {
        if let Ok(rd) = fs::read_dir(format!("/proc/{pid}/fd"))
            && rd.flatten().any(|e| fs::read_link(e.path()).is_ok_and(|l| l == target))
        {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("process {pid} never opened {}", target.display());
}

#[cfg(debug_assertions)]
fn spawn_compile(r: &Root, fault: &str) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_imvscan"))
        .env("IMVSCAN_FAULT", fault)
        .arg("--root")
        .arg(&r.0)
        .args(["signatures", "compile"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap()
}

/// Regression (verify, then reopen by name): the local rules were type-checked by path and
/// then opened by path, following symlinks, so a rule file replaced meanwhile by a symlink
/// to another file had that file copied into the generation. The compiler now opens each
/// source once and copies and hashes from that descriptor: the swap is never read.
#[cfg(debug_assertions)]
#[test]
fn local_rule_swapped_after_open_is_compiled_from_the_opened_file() {
    let r = Root::new("swapsrc");
    setup(&r);
    let rule = r.p("etc/imvscan/rules.d/local.ndb");
    let original = fs::read(&rule).unwrap();
    let secret = r.w("outside/secret.ndb", format!("Secret.Rule:0:*:{}\n", hex(b"SECRET-CONTENT")).as_bytes());
    let child = spawn_compile(&r, "delay:compile_source_opened");
    // The compiler pauses with the rule file open: replace the file by a symlink meanwhile.
    wait_for_open_fd(child.id(), &rule);
    fs::remove_file(&rule).unwrap();
    std::os::unix::fs::symlink(&secret, &rule).unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let staged = fs::read(r.p("var/lib/imvscan/signatures/generations/000001/sources/local/local.ndb")).unwrap();
    assert_eq!(staged, original, "the generation holds the swapped-in file, not the one that was opened and hashed");
    assert_eq!(r.run(&["signatures", "verify"]).0, 0);
}

/// Regression (digest recorded, then parsed by name): the staged copies were hashed for the
/// manifest and then parsed by path without verification, so a copy changed in between was
/// compiled under the digest of the original. Each copy is now parsed verified against its
/// recorded digest in the same read: the change is refused and nothing is published.
#[cfg(debug_assertions)]
#[test]
fn staged_copy_changed_before_parse_is_refused() {
    let r = Root::new("swapstage");
    setup(&r);
    let child = spawn_compile(&r, "delay:compile_before_parse");
    let staged = r.p("var/lib/imvscan/signatures/staging/000001/sources/local/local.ndb");
    let t0 = std::time::Instant::now();
    while !staged.exists() {
        assert!(t0.elapsed() < std::time::Duration::from_secs(20), "the compiler never staged {}", staged.display());
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // The copies are complete before the pause point; the pause lasts 1.5 s.
    std::thread::sleep(std::time::Duration::from_millis(300));
    let evil = staged.with_file_name(".evil");
    fs::write(&evil, format!("Evil.Rule:0:*:{}\n", hex(b"clean")).as_bytes()).unwrap();
    fs::rename(&evil, &staged).unwrap();
    let o = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{err}");
    assert!(err.contains("changed before it was compiled"), "{err}");
    let (_, st, _) = r.run(&["signatures", "status"]);
    assert_eq!(st["generations"], serde_json::json!([]), "{st}");
    assert!(fs::read_dir(r.p("var/lib/imvscan/signatures/staging")).unwrap().next().is_none(), "failed staging removed");
}

/// The bounded health check examines each source on its own descriptor and follows no
/// symlink: a source replaced by a link to an identical copy is not accepted, and a clean
/// generation passes with the compile lock read from the kernel's lock table.
#[test]
fn health_refuses_a_generation_source_replaced_by_a_symlink() {
    use std::os::unix::fs::PermissionsExt;
    let r = Root::new("genlink");
    setup(&r);
    assert_eq!(r.run(&["signatures", "compile"]).0, 0);
    let health = || r.run(&["report", "health", "--json"]).1.to_string();
    assert!(!health().contains("not a regular file"), "{}", health());
    let src = r.p("var/lib/imvscan/signatures/generations/000001/sources/local/local.ndb");
    let copy = r.w("outside/copy.ndb", &fs::read(&src).unwrap());
    fs::set_permissions(src.parent().unwrap(), fs::Permissions::from_mode(0o750)).unwrap();
    fs::remove_file(&src).unwrap();
    std::os::unix::fs::symlink(&copy, &src).unwrap();
    let h = health();
    assert!(h.contains("is corrupt") && h.contains("not a regular file"), "{h}");
}
