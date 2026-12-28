// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Rule set in use, with the real program: a trusted set is used, a refused or removed one leaves the active rules
// Implements: ADR-037, ADR-048
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test cases for the choice of the rule set
// =============================================================================
//! The program is the debug build of the tests: only that one takes another release key from
//! IMVSCAN_TEST_RELEASE_KEY. The key is made in memory; only its public part is written.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;
#[path = "support/rule_set.rs"]
mod rule_set;
use rule_set::{Key, Set, key, noon, source, stolen};

const BASE: &str = "20261222.1";
const NEW: &str = "20261223.1";
const A: &str = "signature-base";
const B: &str = "eset-malware-ioc";

fn yara(name: &str, text: &str) -> String {
    format!("rule {name} {{ meta: author = \"Test\" strings: $a = \"{text}\" condition: $a }}\n")
}

/// The files below signatures/ of a set: for each provider its rule files and the list.
fn signatures(version: &str, providers: &[(&str, &[(&str, String)])]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (p, files) in providers {
        let list: Vec<Value> = files
            .iter()
            .map(|(n, d)| {
                let format = if n.ends_with(".ign2") { "ign2" } else { "yara" };
                json!({ "name": n, "format": format, "size": d.len(), "sha256": format!("{:x}", Sha256::digest(d)) })
            })
            .collect();
        let id = format!("bundled-{}-0123456789ab-{:08x}", &version[..8], version[9..].parse::<u32>().unwrap());
        let m = json!({ "provider": p, "id": id, "imported_at": "2026-12-22T00:00:00Z", "files": list });
        out.push((format!("signatures/{p}/manifest.json"), m.to_string()));
        out.extend(files.iter().map(|(n, d)| (format!("signatures/{p}/{n}"), d.clone())));
    }
    out
}

fn signed_by(k: &Key, version: &str, providers: &[(&str, &[(&str, String)])]) -> Set {
    let files = signatures(version, providers);
    let files: Vec<(&str, &str)> = files.iter().map(|(n, d)| (n.as_str(), d.as_str())).collect();
    k.set(version, "0.3.0", &files)
}

struct Host {
    dir: PrivateDir,
    key: Key,
    trusted: bool,
}

impl Host {
    /// The program package with the baseline: provider A finds "OLD-MARK-A" and "BOTH-MARK", B "MARK-B".
    fn new(tag: &str) -> Host {
        Host::with(tag, key(1))
    }
    fn with(tag: &str, key: Key) -> Host {
        let h = Host { dir: PrivateDir::new(tag), key, trusted: true };
        for p in [A, B] {
            let def = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("data/feeds/{p}.toml"));
            h.w(&format!("usr/share/imvscan/feeds/{p}.toml"), &fs::read_to_string(def).unwrap());
        }
        for (n, d) in signatures(BASE, &[(A, &old_a()), (B, &[("b.yar", yara("B", "MARK-B"))])]) {
            h.w(&format!("usr/share/imvscan/{n}"), &d);
        }
        h.w("usr/share/imvscan/rule-set.json", &json!({ "version": BASE }).to_string());
        h.w("key/fingerprint", &h.key.pair_fingerprint());
        h.w("key/release-key.asc", &h.key.public);
        for m in ["OLD-MARK-A", "NEW-MARK-A", "BOTH-MARK", "MARK-B", "OWN-MARK", "SUPPRESSED-MARK"] {
            h.w(&format!("tree/{m}"), m);
        }
        h
    }
    fn w(&self, rel: &str, d: &str) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, d).unwrap();
    }
    fn package(&self) -> PathBuf {
        self.dir.join("usr/share/imvscan-rules")
    }
    fn remove_package(&self) {
        fs::remove_dir_all(self.package()).unwrap();
    }
    fn signed(&self, version: &str, providers: &[(&str, &[(&str, String)])]) -> Set {
        signed_by(&self.key, version, providers)
    }
    /// Install the package imvscan-rules, without its script.
    fn install(&self, set: &Set) {
        let _ = fs::remove_dir_all(self.package());
        for (n, d) in set {
            let p = self.package().join(n);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, d).unwrap();
        }
    }
    fn command(&self, args: &[&str]) -> (i32, String, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        if self.trusted {
            c.env("IMVSCAN_TEST_RELEASE_KEY", self.dir.join("key"));
        }
        let o = c.arg("--root").arg(&*self.dir).args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str]) -> (i32, Value, String) {
        let (code, out, err) = self.command(args);
        (code, serde_json::from_str(&out).unwrap_or(Value::Null), err)
    }
    /// The files that a scan reports, and the messages. Each file has one finding: no rule is active twice.
    fn scan(&self) -> (Vec<String>, String) {
        let tree = self.dir.join("tree");
        let (code, v, err) = self.json(&["scan", "--all", "--full", "--format", "json", tree.to_str().unwrap()]);
        assert_eq!(code, 1, "{err}");
        let mut out = Vec::new();
        for f in v["files"].as_array().unwrap() {
            let n = f["findings"].as_array().map_or(0, Vec::len);
            assert!(n < 2, "{f}");
            if n == 1 {
                out.push(f["path"].as_str().unwrap().rsplit('/').next().unwrap().to_string());
            }
        }
        out.sort();
        (out, err)
    }
    fn found(&self) -> Vec<String> {
        self.scan().0
    }
    fn status(&self) -> Value {
        let (code, v, err) = self.json(&["signatures", "status"]);
        assert_eq!(code, 0, "{err}");
        // The same answer in status.
        assert_eq!(self.json(&["status", "--json"]).1["included_rules"], v["included_rules"]);
        v
    }
    fn in_use(&self) -> (String, String) {
        let v = self.status();
        let u = &v["included_rules"]["in_use"];
        (u["version"].as_str().unwrap_or("none").into(), u["signature"].as_str().unwrap_or("none").into())
    }
    fn generation(&self) -> String {
        self.status()["current"].as_str().unwrap_or("none").into()
    }
    fn if_needed(&self) -> (Value, String) {
        let (code, v, err) = self.json(&["signatures", "compile", "--if-needed"]);
        assert_eq!(code, 0, "{err}");
        (v, err)
    }
}

fn old_a() -> [(&'static str, String); 1] {
    [("a.yar", yara("Old", "OLD-MARK-A") + &yara("Both", "BOTH-MARK"))]
}
fn new_a() -> [(&'static str, String); 1] {
    [("a.yar", yara("New", "NEW-MARK-A") + &yara("Both", "BOTH-MARK"))]
}
fn b() -> [(&'static str, String); 1] {
    [("b.yar", yara("B", "MARK-B"))]
}
fn is(version: &str, signature: &str) -> (String, String) {
    (version.into(), signature.into())
}

const OLD_FOUND: [&str; 3] = ["BOTH-MARK", "MARK-B", "OLD-MARK-A"];
const NEW_FOUND: [&str; 3] = ["BOTH-MARK", "MARK-B", "NEW-MARK-A"];

/// Acceptance: a trusted set is used, alone, by the next scan and offline.
#[test]
fn a_trusted_set_is_used() {
    let h = Host::new("set-trusted");
    assert_eq!(h.found(), OLD_FOUND, "the baseline works alone");
    assert_eq!(h.in_use(), is(BASE, "program_package"));
    h.install(&h.signed(NEW, &[(A, &new_a()), (B, &b())]));
    let (found, err) = h.scan();
    assert_eq!(found, NEW_FOUND, "{err}");
    assert!(err.contains(&format!("from version {BASE} (the program package) to {NEW} (the package imvscan-rules)")), "{err}");
    assert_eq!(h.in_use(), is(NEW, "verified"));
    let (code, text, _) = h.command(&["signatures", "status", "--format", "human"]);
    assert!(code == 0 && text.contains("signature verified now"), "{text}");
    let doctor = h.json(&["doctor", "--json"]).1;
    let c = doctor["checks"].as_array().unwrap().iter().find(|c| c["check"] == "included_rules").unwrap();
    assert_eq!(c["level"], "ok", "{c}");
    assert!(c["detail"].as_str().unwrap().contains("signature verified in this run"));
    // A scan that has the newest rules looks at no signature: it does not even see that one is broken.
    let sig = h.package().join("rule-set.json.asc");
    let good = fs::read(&sig).unwrap();
    fs::write(&sig, "x").unwrap();
    let (found, err) = h.scan();
    assert_eq!((found, err.contains("imvscan:")), (NEW_FOUND.map(String::from).to_vec(), false), "{err}");
    assert_eq!(h.in_use(), is(NEW, "not_checked"), "a status command looks");
    fs::write(&sig, good).unwrap();
    // Nothing more to do: no second compile.
    let g = h.generation();
    assert_eq!(h.if_needed().0["needed"], false);
    assert_eq!((h.scan().1.contains("imvscan:"), h.generation()), (false, g));

    // First scan ever with both packages: one compile, of the set.
    let h = Host::new("set-first");
    h.install(&h.signed(NEW, &[(A, &new_a()), (B, &b())]));
    assert_eq!((h.found(), h.generation()), (NEW_FOUND.map(String::from).to_vec(), "000001".into()));
}

/// Acceptance: a set that is refused leaves the active rules as they are, and says so.
#[test]
fn a_refused_set_leaves_the_active_rules() {
    let h = Host::new("set-refused");
    h.found();
    let before = h.generation();
    let good = h.signed(NEW, &[(A, &new_a()), (B, &b())]);
    let with = |f: &dyn Fn(&mut Set)| {
        let mut s = good.clone();
        f(&mut s);
        s
    };
    let other = Host { dir: PrivateDir::new("set-other-key"), key: key(2), trusted: true };
    let cases = [
        ("changed rule", with(&|s| s.get_mut("signatures/signature-base/a.yar").unwrap().push(b'\n')), "damaged"),
        ("missing file", with(&|s| drop(s.remove("signatures/signature-base/a.yar"))), "damaged"),
        ("no signature", with(&|s| drop(s.remove("rule-set.json.asc"))), "signature_refused"),
        ("another key", other.signed(NEW, &[(A, &new_a()), (B, &b())]), "signature_refused"),
        ("newer program", h.key.set(NEW, "99.0.0", &[("signatures/x/a.yar", "x")]), "program_too_old"),
        ("no version", with(&|s| drop(s.insert("rule-set.json".into(), b"{}".to_vec()))), "signature_refused"),
    ];
    let healthy = h.json(&["doctor", "--json"]).0;
    for (name, set, state) in &cases {
        h.install(set);
        let (found, err) = h.scan();
        assert_eq!(found, OLD_FOUND, "{name}");
        assert!(err.contains("NOT USED"), "{name}: {err}");
        assert!(h.if_needed().1.contains("NOT USED"), "{name}");
        // The administrator's own compile does not use it either.
        assert_eq!(h.json(&["signatures", "compile"]).0, 0, "{name}");
        assert_eq!(h.found(), OLD_FOUND, "{name}");
        assert_eq!(h.in_use(), is(BASE, "program_package"), "{name}");
        let n = &h.status()["included_rules"]["not_used"];
        assert_eq!((n.as_array().unwrap().len(), n[0]["state"].as_str().unwrap()), (1, *state), "{name}: {n}");
        let (code, v, _) = h.json(&["doctor", "--json"]);
        assert_eq!(code, healthy, "{name}: a warning only");
        assert!(v["checks"].as_array().unwrap().iter().any(|c| c["check"] == "included_rules" && c["level"] == "warn"), "{name}");
    }
    h.remove_package();
    let kept = h.status()["generations"].to_string();
    assert!(!before.is_empty() && !kept.is_empty());

    // A build without a release key trusts no set; its own rules work.
    let h = Host { trusted: false, ..Host::new("set-no-key") };
    h.install(&h.signed(NEW, &[(A, &new_a()), (B, &b())]));
    let (found, err) = h.scan();
    assert_eq!(found, OLD_FOUND);
    assert!(err.contains("signed rule updates are not available in this version"), "{err}");
    assert_eq!(h.in_use(), is(BASE, "program_package"));
}

/// The words for updates name only what this build can do: without a release key neither the command nor the package
/// for signed rules.
#[test]
fn signed_updates_are_named_only_by_a_build_with_a_key() {
    for trusted in [true, false] {
        let h = Host { trusted, ..Host::new(if trusted { "words-key" } else { "words-no-key" }) };
        h.w("usr/share/imvscan/rule-set.json", &json!({ "version": "20260102.1" }).to_string());
        assert_eq!(h.found(), OLD_FOUND);
        let text = h.command(&["status"]).1;
        assert!(text.contains("Included rules: with new packages"), "{text}");
        assert_eq!(text.contains("imvscan-update rules"), trusted, "{text}");
        let warnings = h.status()["included_rules"]["warnings"].to_string();
        assert!(warnings.contains("the included rules 20260102.1 are "), "{warnings}");
        assert!(warnings.contains(" days old; look for a newer version of iMVScan"), "{warnings}");
        assert!(!warnings.contains("install") && !warnings.contains("imvscan-rules"), "{warnings}");
    }
}

/// The set of the active rules is damaged or gone: its rules stay, other compiles go on, and only the
/// administrator goes back.
#[test]
fn no_silent_downgrade() {
    let h = Host::new("set-downgrade");
    h.install(&h.signed(NEW, &[(A, &new_a()), (B, &b())]));
    assert_eq!(h.found(), NEW_FOUND);
    let g = h.generation();
    let rule = h.package().join("signatures/signature-base/a.yar");
    fs::write(&rule, yara("Changed", "OLD-MARK-A")).unwrap();
    assert_eq!((h.found(), h.generation()), (NEW_FOUND.map(String::from).to_vec(), g.clone()));
    assert_eq!(h.in_use(), is(NEW, "not_checked"));
    // A command that looks for newer rules names the set. It is the one in use, so nobody says that it is not used.
    let err = h.if_needed().1;
    assert!(err.contains(&format!("the rule set {NEW} of the package imvscan-rules is refused now")) && !err.contains("NOT USED"), "{err}");
    let v = &h.status()["included_rules"];
    assert!(v["not_used"].as_array().unwrap().is_empty() && v["warnings"].to_string().contains("refused now"), "{v}");
    // Own rules are compiled; the refused set changes nothing else.
    h.w("etc/imvscan/rules.d/own.yar", &yara("Own", "OWN-MARK"));
    assert_eq!(h.json(&["signatures", "compile"]).0, 0);
    let with_own = ["BOTH-MARK", "MARK-B", "NEW-MARK-A", "OWN-MARK"];
    assert_eq!(h.found(), with_own);
    // Removed: the same.
    h.remove_package();
    let g = h.generation();
    assert_eq!(h.if_needed().0["needed"], false);
    assert_eq!((h.found(), h.generation(), h.in_use()), (with_own.map(String::from).to_vec(), g, is(NEW, "not_checked")));
    // A provider of the administrator changes: compiled with the rules of the set.
    h.w(
        "usr/share/imvscan/feeds/mine.toml",
        "[provider]\nid = \"mine\"\nname = \"Mine\"\ncategory = \"community\"\nlicense_model = \"free\"\n[acquisition]\nmethod = \
         \"local-import\"\n[compatibility]\nformats = [\"yara\"]\n[policy]\nauthorization_required = false\nredistribution = false\n\
         allow_local_compilation = true\n[retention]\nexpiry_policy = \"none\"\n",
    );
    h.w("etc/imvscan/feeds.d/mine.toml", "[feed]\nenabled = true\n");
    h.w("in/mine.yar", &yara("Mine", "OLD-MARK-A"));
    let dir = h.dir.join("in");
    let (code, _, err) = h.json(&["feeds", "import", "mine", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(h.if_needed().0["needed"], true);
    assert_eq!((h.found().len(), h.in_use()), (5, is(NEW, "not_checked")));
    // Back to the rules of the program: asked for, and said.
    let (code, _, err) = h.json(&["signatures", "compile"]);
    assert_eq!(code, 0);
    assert!(err.contains(&format!("went BACK from version {NEW}")) && err.contains(BASE), "{err}");
    assert_eq!(h.in_use(), is(BASE, "program_package"));
}

fn doctor(h: &Host) -> (i32, Vec<Value>) {
    let (code, v, _) = h.json(&["doctor", "--json"]);
    (code, v["checks"].as_array().unwrap().iter().filter(|c| c["check"] == "included_rules").cloned().collect())
}

/// The key of the rules in use is revoked by a new version of the program: the compile that its package starts
/// goes back to the rules of the program, and every command says it.
#[test]
fn revoked_rules_are_replaced_after_an_upgrade() {
    let (thief, owner) = stolen(3);
    let h = Host::with("set-revoked", thief);
    h.install(&h.signed(NEW, &[(A, &new_a()), (B, &b())]));
    assert_eq!((h.found(), h.in_use()), (NEW_FOUND.map(String::from).to_vec(), is(NEW, "verified")));
    let healthy = doctor(&h).0;
    // The new program knows the revocation.
    h.w("key/release-key.asc", &owner.public);
    assert_eq!(h.in_use(), is(NEW, "revoked"));
    let v = &h.status()["included_rules"];
    assert!(v["not_used"].as_array().unwrap().is_empty() && v["in_use"]["signed_by"].is_string(), "{v}");
    assert!(v["warnings"][0].as_str().unwrap().contains(&format!("in use, version {NEW}, are REVOKED")), "{v}");
    for args in [&["signatures", "status", "--format", "human"][..], &["status"]] {
        let (_, text, _) = h.command(args);
        assert!(text.contains("REVOKED") && !text.contains("NOT USED"), "{text}");
    }
    let (code, checks) = doctor(&h);
    assert!(
        code != healthy && checks.iter().any(|c| c["level"] == "fail" && c["detail"].as_str().unwrap().contains("REVOKED")),
        "{checks:?}"
    );

    let (v, err) = h.if_needed();
    assert!(v["activated"] == true && err.contains("REVOKED: the signing key"), "{err}");
    assert_eq!(h.in_use(), is(BASE, "program_package"));
    let (found, err) = h.scan();
    assert_eq!(found, OLD_FOUND);
    assert!(err.contains(&format!("the rule set {NEW} of the package imvscan-rules is NOT USED: REVOKED")), "{err}");
    assert_eq!(doctor(&h).0, healthy, "a set that is not used is a warning");
    // Once is enough.
    let g = h.generation();
    assert_eq!((h.if_needed().0["needed"].clone(), h.generation()), (false.into(), g));

    // The administrator goes back to the old generation: the next scan knows the key, without a check of a signature.
    h.remove_package();
    assert_eq!(h.json(&["signatures", "rollback"]).0, 0);
    let (found, err) = h.scan();
    assert_eq!(found, OLD_FOUND, "{err}");
    assert!(err.contains("REVOKED"), "{err}");
    assert_eq!(h.in_use(), is(BASE, "program_package"));
}

/// The same with a revocation that comes with a set: also if that set is older than the one of the thief, and also
/// for the administrator's own compile. It counts for ever.
#[test]
fn a_revocation_in_a_set_replaces_the_rules_in_use() {
    for command in ["--if-needed", ""] {
        let (thief, owner) = stolen(3);
        let h = Host::with("set-revoked-by-set", thief);
        h.install(&h.signed("20261224.1", &[(A, &old_a()), (B, &b())]));
        assert_eq!(h.found(), OLD_FOUND);
        h.install(&signed_by(&owner, NEW, &[(A, &new_a()), (B, &b())]));
        let args: Vec<&str> = ["signatures", "compile", command].into_iter().filter(|a| !a.is_empty()).collect();
        let (code, _, err) = h.json(&args);
        assert!(code == 0 && err.contains("REVOKED") && err.contains(&format!("In use now: {NEW}")), "{err}");
        assert_eq!((h.found(), h.in_use()), (NEW_FOUND.map(String::from).to_vec(), is(NEW, "verified")));
        // The thief again, with the old key file and a higher version. The set of the owner is not there any more.
        h.install(&h.signed("20261224.2", &[(A, &old_a()), (B, &b())]));
        let (found, err) = h.scan();
        assert_eq!(found, NEW_FOUND);
        assert!(err.contains("NOT USED: REVOKED"), "{err}");

        // The list of revoked keys is damaged: no signed set is accepted, every scan says so, and the rules stay.
        let list = h.dir.join("var/lib/imvscan/rule-sets/known-keys.json");
        fs::write(&list, "{}").unwrap();
        h.remove_package();
        let (found, err) = h.scan();
        assert_eq!(found, NEW_FOUND);
        assert!(err.contains("the list of revoked keys") && err.contains("cannot be used"), "{err}");
        assert!(doctor(&h).1.iter().any(|c| c["level"] == "warn" && c["detail"].as_str().unwrap().contains("known-keys.json")));
        h.install(&signed_by(&owner, "20261224.3", &[(A, &old_a()), (B, &b())]));
        assert_eq!(h.found(), NEW_FOUND);
        assert_eq!(h.status()["included_rules"]["not_used"][0]["state"], "key_list_damaged");
    }
}

/// What the administrator decided holds for a newer set.
#[test]
fn settings_and_own_rules_hold_for_a_newer_set() {
    let h = Host::new("set-settings");
    h.w("etc/imvscan/rules.d/own.yar", &yara("Own", "OWN-MARK"));
    h.w(&format!("etc/imvscan/feeds.d/{B}.toml"), "[feed]\nenabled = false\n");
    assert_eq!(h.found(), ["BOTH-MARK", "OLD-MARK-A", "OWN-MARK"]);
    let mut a = new_a().to_vec();
    a[0].1 += &yara("Suppressed", "SUPPRESSED-MARK");
    a.push(("x.ign2", "Suppressed\n".into()));
    h.install(&h.signed(NEW, &[(A, &a), (B, &b())]));
    assert_eq!(h.found(), ["BOTH-MARK", "NEW-MARK-A", "OWN-MARK"]);
    // The rule file of the provider that is off is known as a file of iMVScan.
    let p = h.package();
    let (_, v, err) = h.json(&["scan", "--all", "--format", "json", p.to_str().unwrap()]);
    assert!(v["files"].as_array().unwrap().iter().all(|f| f["findings"].as_array().is_none_or(|x| x.is_empty())), "{v} {err}");
    // On again: from the same set.
    fs::remove_file(h.dir.join(format!("etc/imvscan/feeds.d/{B}.toml"))).unwrap();
    assert_eq!(h.found(), ["BOTH-MARK", "NEW-MARK-A", "OWN-MARK"], "only a compile puts a setting into effect");
    h.if_needed();
    assert_eq!(h.found(), ["BOTH-MARK", "MARK-B", "NEW-MARK-A", "OWN-MARK"]);
    // A rollback of the administrator stays until there is a newer set.
    assert_eq!(h.json(&["signatures", "rollback"]).0, 0);
    let g = h.generation();
    h.if_needed();
    h.found();
    assert_eq!(h.generation(), g);
}

/// A set that lost a provider is not taken by itself; one with fewer rules is, with the numbers.
#[test]
fn losses_are_reported_with_numbers() {
    let h = Host::new("set-losses");
    h.found();
    let g = h.generation();
    h.install(&h.signed(NEW, &[(A, &new_a())]));
    let (found, err) = h.scan();
    assert_eq!((found, h.generation()), (OLD_FOUND.map(String::from).to_vec(), g));
    assert!(err.contains(&format!("{B}: 1 active rules before, 0 after")), "{err}");
    h.install(&h.signed("20261224.1", &[(A, &[("a.yar", yara("New", "NEW-MARK-A"))]), (B, &b())]));
    let (found, err) = h.scan();
    assert_eq!(found, ["MARK-B", "NEW-MARK-A"]);
    assert!(err.contains(&format!("{A} has fewer active rules in the new set: 2 before, 1 now")), "{err}");
}

fn with_sources(h: &Host, version: &str, providers: &[(&str, &[(&str, String)])], sources: &[Value]) -> Set {
    let files = signatures(version, providers);
    let files: Vec<(&str, &str)> = files.iter().map(|(n, d)| (n.as_str(), d.as_str())).collect();
    h.key.set_of(version, "0.3.0", &files, noon(version), sources)
}

/// What the list says about each source is shown as it stands there, and the age of its check is judged by this clock.
#[test]
fn the_state_of_each_source_is_shown() {
    let h = Host::new("set-sources");
    let far = "2999-12-31";
    let (checked, late) = (source(A, NEW, "2026-12-20", far), source(B, "20261201.1", "2026-01-01", "2026-03-01"));
    h.install(&with_sources(&h, NEW, &[(A, &new_a()), (B, &b())], &[late, checked]));
    let (found, err) = h.scan();
    assert_eq!(found, NEW_FOUND, "{err}");
    let v = h.status();
    let s = &v["included_rules"]["in_use"]["sources"];
    assert_eq!((s[0]["provider"].as_str(), s[0]["state"].as_str()), (Some(B), Some("check_overdue")), "{s}");
    assert_eq!((s[1]["provider"].as_str(), s[1]["state"].as_str()), (Some(A), Some("checked")), "{s}");
    assert_eq!((s[1]["since"].as_str(), s[1]["checked_at"].as_str()), (Some(NEW), Some("2026-12-20")), "{s}");
    // One warning, with the late source only. It changes no exit code.
    let w = v["included_rules"]["warnings"].to_string();
    let said = v["included_rules"]["warnings"][0].as_str().unwrap();
    let (_, err) = h.scan();
    assert_eq!(err.matches(&format!("imvscan: warning: {said}\n")).count(), 1, "a scan says it too, once: {err}");
    assert!(w.contains(&format!("last looked for changes of {B} on 2026-01-01")) && !w.contains(A), "{w}");
    let (code, text, _) = h.command(&["status"]);
    assert_eq!(code, 0);
    assert!(
        text.contains(&format!("{B}: 2 rules, content of 2026-12-01, revision 0123456789ab, checked by iMVScan on 2026-01-01")),
        "{text}"
    );
    // The generation keeps what the list said when the set is not there any more.
    h.remove_package();
    assert_eq!(&h.status()["included_rules"]["in_use"]["sources"], s);

    // A day in the future: nothing is said about the age.
    let h = Host::new("set-sources-clock");
    let checked = |id: &str| source(id, NEW, "2999-01-01", far);
    h.install(&with_sources(&h, NEW, &[(A, &new_a()), (B, &b())], &[checked(B), checked(A)]));
    h.if_needed();
    let s = &h.status()["included_rules"]["in_use"]["sources"][0];
    assert_eq!((s["state"].as_str(), &s["checked_days"]), (Some("unknown"), &Value::Null), "{s}");
}

/// A source that the signed list withdraws goes with its reason. Without that word the same loss holds the set back.
#[test]
fn a_withdrawn_source_is_no_damage() {
    let h = Host::new("set-withdrawn");
    assert_eq!(h.found(), OLD_FOUND);
    let day = |id: &str| source(id, NEW, "2026-12-20", "2999-12-31");
    h.install(&with_sources(&h, NEW, &[(A, &new_a())], &[day(A)]));
    let (found, err) = h.scan();
    assert_eq!(found, OLD_FOUND);
    assert!(err.contains(&format!("{B}: 1 active rules before, 0 after")), "{err}");

    let mut gone = day(B);
    gone["withdrawn"] = "The source has ended".into();
    h.install(&with_sources(&h, "20261224.1", &[(A, &new_a())], &[gone, day(A)]));
    let (found, err) = h.scan();
    assert_eq!(found, ["BOTH-MARK", "NEW-MARK-A"], "{err}");
    assert!(
        err.contains(&format!("{B} is not part of the included rules any more: The source has ended. Its 1 rules are not used")),
        "{err}"
    );
    let s = &h.status()["included_rules"]["in_use"]["sources"][0];
    assert_eq!((s["state"].as_str(), s["reason"].as_str()), (Some("withdrawn"), Some("The source has ended")), "{s}");
}

/// The rules of the program package are newer, or the same: the signed set is not used and gives no warning.
#[test]
fn an_older_set_is_not_used() {
    // The same version has the same files.
    for (v, a) in [(BASE, old_a()), ("20261201.9", new_a())] {
        let h = Host::new("set-older");
        h.install(&h.signed(v, &[(A, &a), (B, &b())]));
        let (found, err) = h.scan();
        assert_eq!(found, OLD_FOUND, "{v}");
        assert!(!err.contains("warning"), "{err}");
        assert_eq!(h.in_use(), is(BASE, "program_package"));
        assert!(h.status()["included_rules"]["warnings"].as_array().unwrap().is_empty());
        let p = h.package();
        let (_, v, _) = h.json(&["scan", "--all", "--format", "json", p.to_str().unwrap()]);
        assert!(v["files"].as_array().unwrap().iter().all(|f| f["findings"].as_array().is_none_or(|x| x.is_empty())), "{v}");
    }
}
