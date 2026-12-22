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
// =============================================================================
//! Feed registry + generation lifecycle (AC-03, SEC-004, SEC-012). Portable mode, synthetic data.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

static N: AtomicU32 = AtomicU32::new(0);

struct Root(PathBuf);
impl Root {
    fn new(tag: &str) -> Self {
        let r = std::env::temp_dir().join(format!("imvscan-lc-{}-{}-{}", std::process::id(), tag, N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(&r).unwrap();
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
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan")).env(env.0, env.1).arg("--root").arg(&self.0).args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), serde_json::from_slice(&o.stdout).unwrap_or(Value::Null), String::from_utf8_lossy(&o.stderr).into())
    }
    fn scan(&self, extra: &[&str]) -> (i32, Value, String) {
        let tree = self.p("tree");
        let mut a = vec!["scan", "--all"];
        a.extend_from_slice(extra);
        a.push(tree.to_str().unwrap());
        self.run(&a)
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&self.0).status();
        let _ = fs::remove_dir_all(&self.0);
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
fn shipped_provider_definitions_load_and_only_the_bundled_one_is_eligible() {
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
    assert_eq!(ps.len(), 8);
    for p in ps {
        let bundled = p["id"] == "signature-base";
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
    assert!(err.contains("not enabled") && err.contains("authorization status 'none'"), "{err}");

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
    assert!(err.contains("does not match its handoff manifest digest"), "{err}");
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
    assert!(err.contains("no active signature generation"), "{err}");
    r.w("usr/share/imvscan/feeds/synth-test.toml", (SYNTH_DEF.to_string() + "\n[extra]\nunknown = 1\n").as_bytes());
    let (code, _, err) = r.run(&["feeds", "list"]);
    assert_eq!(code, 3, "unknown keys are rejected: {err}");
    r.w("usr/share/imvscan/feeds/synth-test.toml", SYNTH_DEF.as_bytes());
    r.w("etc/imvscan/feeds.d/ghost.toml", b"[feed]\nenabled = true\n");
    let (code, _, err) = r.run(&["feeds", "list"]);
    assert_eq!(code, 3);
    assert!(err.contains("no provider definition 'ghost'"), "{err}");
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

/// Root with the shipped provider definitions and the bundled rules, as a package installs them.
fn day0(tag: &str) -> Root {
    let r = Root::new(tag);
    for (from, to) in
        [("data/feeds", "usr/share/imvscan/feeds"), ("data/signatures/signature-base", "usr/share/imvscan/signatures/signature-base")]
    {
        fs::create_dir_all(r.p(to)).unwrap();
        for e in fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(from)).unwrap() {
            let e = e.unwrap();
            fs::copy(e.path(), r.p(to).join(e.file_name())).unwrap();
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
    r.w("etc/imvscan/feeds.d/signature-base.toml", b"[feed]\nenabled = false\n");
    let (code, v, _) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["needed"]), (0, &Value::Bool(false)));
    let (code, _, err) = r.scan(&[]);
    assert_eq!(code, 3);
    assert!(err.contains("no active signature generation"), "{err}");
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
    // The installed files and the generation: no match, all accounted for.
    for d in ["usr/share/imvscan/signatures", "var/lib/imvscan/signatures"] {
        let (code, v, err) = r.run(&["scan", "--all", "--format", "json", r.p(d).to_str().unwrap()]);
        assert_eq!((code, &v["counts"]["files_detected"]), (0, &0.into()), "{d}: {err}");
        assert!(v["scope_coverage"]["policy_excluded_by_reason"]["own_rule_file"].as_u64().unwrap() > 5);
    }
}

#[test]
fn the_rule_compiler_reads_every_declared_rule() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/signatures/signature-base");
    let text = fs::read_to_string(dir.join("bundle.toml")).unwrap();
    let count: u64 = text.lines().find_map(|l| l.strip_prefix("rule_count = ")).unwrap().trim().parse().unwrap();
    let r = day0("count");
    let (code, v, err) = r.scan(&["--format", "json"]);
    assert_eq!(code, 1, "{err}");
    assert_eq!(v["summary"]["rules_received"], count, "bundle.toml and the rule compiler agree");
    assert_eq!(v["summary"]["rules_not_executed"], 0);
}

#[test]
fn concurrent_first_scans_all_get_the_rules() {
    let r = day0("parallel");
    let tree = r.p("tree");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_imvscan"))
            .arg("--root")
            .arg(&r.0)
            .args(["scan", "--all", "--format", "json"])
            .arg(&tree)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    for c in [run(), run(), run()] {
        let o = c.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(1), "{}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(r.run(&["signatures", "status"]).1["generations"].as_array().unwrap().len(), 1);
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
    assert_eq!(r.scan(&[]).0, 0, "the web shell is not matched while the rules are off");
    fs::remove_file(off).unwrap();
    let (code, v, err) = r.run(&["signatures", "compile", "--if-needed"]);
    assert_eq!((code, &v["activated"]), (0, &Value::Bool(true)), "{err}");
    assert_eq!(r.scan(&[]).0, 1);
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
