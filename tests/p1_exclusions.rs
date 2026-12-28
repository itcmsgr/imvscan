// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: IGN/IGN2 exclusion-list acceptance tests with synthetic data
// Implements: ADR-041
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — exclusion test implementation with synthetic fixtures
// =============================================================================
//! IGN/IGN2 exclusion lists (ADR-041). Synthetic data only.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use md5::{Digest, Md5};
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Dir(PrivateDir);
impl Dir {
    fn new(tag: &str) -> Self {
        let d = PrivateDir::new(tag);
        Dir(d)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn w(&self, rel: &str, data: &str) {
        let p = self.p(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
}

/// With a root of its own: without one the program uses the installed iMVScan or the directories of the user, where only one scan runs at a time.
fn imvscan(args: &[&str]) -> (i32, Value, String) {
    root_run(&Dir::new("root"), args)
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

fn md5hex(s: &str) -> String {
    Md5::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn detected_names(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| f["findings"].as_array().unwrap().iter().map(|x| x["rule_name"].as_str().unwrap().to_string()))
        .collect();
    out.sort();
    out
}

fn src<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["coverage"]["sources"].as_array().unwrap().iter().find(|s| s["source"] == name).unwrap()
}

#[test]
fn ign2_grammar_normalization_md5_and_precedence() {
    let d = Dir::new("sem");
    let one = format!("Sig.One:0:*:{}", hex("MARKER-ONE"));
    let two = format!("Sig.Two:0:*:{}", hex("MARKER-TWO"));
    let three = format!("Sig.Three.UNOFFICIAL:0:*:{}", hex("MARKER-THREE"));
    let four = format!("Sig.Four:0:*:{}", hex("MARKER-FOUR"));
    let dup = format!("Sig.Dup:0:*:{}", hex("MARKER-ONE")); // identical content to Sig.One
    let brace = format!("Sig.Five.{{HEX}}:0:*:{}", hex("MARKER-FIVE"));
    d.w("r/a.ndb", &format!("{one}\n{two}\n{three}\n{four}\n{dup}\n{brace}\n"));
    let size = "MARKER-HASH".len();
    d.w("r/b.hdb", &format!("{}:{size}:Hash.Sig\n", md5hex("MARKER-HASH")));
    d.w("r/c.yar", "rule Yara_Kept { strings: $a = \"MARKER-YKEEP\" condition: $a }\nrule Yara_Gone { strings: $a = \"MARKER-YGONE\" condition: $a }\n");
    d.w(
        "r/x.ign2",
        &format!(
            "# comment\nSig.One\nSig.Two:{}\nSig.Four:{}\nSig.Three\nold.ndb:12:Sig.Five\nHash.Sig\nYara_Gone:{}\nNever.Used\n",
            md5hex(&two),
            md5hex("not the line"),
            md5hex("Yara_Gone"),
        ),
    );
    for (n, c) in [
        ("one", "MARKER-ONE"),
        ("two", "MARKER-TWO"),
        ("three", "MARKER-THREE"),
        ("four", "MARKER-FOUR"),
        ("five", "MARKER-FIVE"),
        ("ykeep", "MARKER-YKEEP"),
        ("ygone", "MARKER-YGONE"),
    ] {
        d.w(&format!("t/{n}.txt"), &format!("..{c}.."));
    }
    d.w("t/hash.bin", "MARKER-HASH");

    let r = d.p("r");
    let (code, cov, err) = imvscan(&["rules", "coverage", r.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(cov["coverage"]["reconciled"], true);
    let x = &cov["coverage"]["exclusions"];
    assert_eq!(x["entries"], 8);
    // Applied: Sig.One (name), Sig.Two (correct line MD5), Sig.Three (normalized .UNOFFICIAL),
    // Sig.Five.{HEX} (legacy 3-field, normalized .{..}), Hash.Sig, Yara_Gone (MD5 of identifier).
    assert_eq!(x["applied"], 6, "{x}");
    assert_eq!(x["unmatched_entries"], 2, "Sig.Four (wrong MD5) and Never.Used"); // entries that suppressed nothing
    assert_eq!(src(&cov, "a.ndb")["suppressed"], 4);
    assert_eq!(src(&cov, "a.ndb")["native_supported"], 2); // Sig.Four + Sig.Dup
    assert_eq!(src(&cov, "b.hdb")["suppressed"], 1);
    assert_eq!(src(&cov, "c.yar")["suppressed"], 1);
    assert_eq!(src(&cov, "c.yar")["native_supported"], 1);
    assert_eq!(src(&cov, "x.ign2")["exclusion_entries"], 8);
    let sup = x["suppressions"].as_array().unwrap();
    assert!(sup.iter().any(|s| s["rule_id"] == "a.ndb:1:Sig.One" && s["excluded_by"] == "local:x.ign2:2"));

    let t = d.p("t");
    let (code, v, _) = imvscan(&["scan", "--rules", r.to_str().unwrap(), t.to_str().unwrap()]);
    assert_eq!(code, 1);
    // Exclusion is applied before deduplication: Sig.Dup (same content as the excluded Sig.One) still detects.
    assert_eq!(detected_names(&v), vec!["Sig.Dup", "Sig.Four", "Yara_Kept"]);
}

#[test]
fn malformed_exclusion_list_fails_closed() {
    for (tag, body) in [
        ("fields", "a:b:c:d\n"),
        ("md5", "Sig.X:1234\n"),
        ("md5hex", "Sig.X:zz5d0b8e8d2f2b0c0a1e1f1a2b3c4d5e\n"),
        ("empty", "Sig.X\n\nSig.Y\n"),
        ("noname", ":d41d8cd98f00b204e9800998ecf8427e\n"),
    ] {
        let d = Dir::new(tag);
        d.w("r/a.ndb", &format!("Sig.X:0:*:{}\n", hex("MARKER-X")));
        d.w("r/bad.ign2", body);
        let (code, _, err) = imvscan(&["rules", "coverage", d.p("r").to_str().unwrap()]);
        assert_eq!(code, 3, "{tag}: {err}");
        assert!(err.contains("malformed exclusion list"), "{tag}: {err}");
    }
}

const DEF: &str = r#"
[provider]
id = "ID"
name = "Synthetic"
category = "commercial"
license_model = "byol"
[acquisition]
method = "local-import"
[compatibility]
formats = ["ndb", "ign2"]
[policy]
authorization_required = true
redistribution = false
allow_local_compilation = false
[retention]
expiry_policy = "provider-defined"
"#;

fn root_run(root: &Dir, args: &[&str]) -> (i32, Value, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_imvscan")).arg("--root").arg(&root.0).args(args).output().unwrap();
    (o.status.code().unwrap_or(-1), serde_json::from_slice(&o.stdout).unwrap_or(Value::Null), String::from_utf8_lossy(&o.stderr).into())
}

fn admin(root: &Dir, id: &str, scope: Option<&str>) {
    let ex = scope.map(|s| format!("[exclusions]\nscope = \"{s}\"\n")).unwrap_or_default();
    root.w(
        &format!("etc/imvscan/feeds.d/{id}.toml"),
        &format!(
            "[feed]\nenabled = true\n[authorization]\nstatus = \"evaluation\"\nreference = \"TEST-1\"\nexpires = \"2099-12-31\"\nlocal_compilation = true\n{ex}"
        ),
    );
}

#[test]
fn exclusions_are_provider_scoped_unless_admin_sets_global() {
    let r = Dir::new("scope");
    for id in ["synth-a", "synth-b"] {
        r.w(&format!("usr/share/imvscan/feeds/{id}.toml"), &DEF.replace("ID", id));
        admin(&r, id, None);
    }
    r.w("in-a/a.ndb", &format!("Own.Sig:0:*:{}\n", hex("MARKER-OWN")));
    r.w("in-a/a.ign2", "Own.Sig\nShared.Name\n");
    r.w("in-b/b.ndb", &format!("Shared.Name:0:*:{}\nOther.Sig:0:*:{}\n", hex("MARKER-SHARED"), hex("MARKER-OTHER")));
    r.w("tree/own.txt", "..MARKER-OWN..");
    r.w("tree/shared.txt", "..MARKER-SHARED..");
    for (id, dir) in [("synth-a", "in-a"), ("synth-b", "in-b")] {
        let (code, _, err) = root_run(&r, &["feeds", "import", id, r.p(dir).to_str().unwrap()]);
        assert_eq!(code, 0, "{err}");
    }
    // Default: synth-a's list suppresses its own rule only; the cross-provider match is reported, not applied.
    let (code, v, err) = root_run(&r, &["signatures", "compile"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(v["exclusions"]["applied"], 1);
    assert_eq!(v["exclusions"]["cross_provider_not_applied"], 1);
    assert_eq!(v["exclusions"]["applied_cross_provider"], 0);
    let tree = r.p("tree");
    let (code, s, _) = root_run(&r, &["scan", tree.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert_eq!(detected_names(&s), vec!["Shared.Name"]);

    // Explicit administrator policy: synth-a's exclusions apply globally, recorded in the manifest.
    admin(&r, "synth-a", Some("global"));
    let (code, v, err) = root_run(&r, &["signatures", "compile"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(v["exclusions"]["global_scope_providers"], serde_json::json!(["synth-a"]));
    assert_eq!(v["exclusions"]["applied_cross_provider"], 1);
    let m: Value = serde_json::from_slice(&fs::read(r.p("var/lib/imvscan/signatures/generations/000002/manifest.json")).unwrap()).unwrap();
    assert_eq!(m["global_exclusion_providers"], serde_json::json!(["synth-a"]));
    let cross: Vec<&Value> =
        m["coverage"]["exclusions"]["suppressions"].as_array().unwrap().iter().filter(|s| s["cross_provider"] == true).collect();
    assert_eq!(cross.len(), 1);
    assert_eq!(cross[0]["rule_provider"], "synth-b");
    // The generation load reproduces the compile-time policy.
    let (code, s, _) = root_run(&r, &["scan", tree.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(detected_names(&s).is_empty());

    // Invalid scope value is a configuration error.
    admin(&r, "synth-a", Some("everything"));
    let (code, _, err) = root_run(&r, &["feeds", "list"]);
    assert_eq!(code, 3);
    assert!(err.contains("exclusions.scope"), "{err}");
}

/// The exclusion list of the administrator applies to the rules of a provider only after an explicit setting. Then it
/// removes the named rule and no other, the record says who did it, and without the setting the rule is back.
#[test]
fn an_own_exclusion_list_reaches_a_provider_rule_only_by_an_explicit_setting() {
    let r = Dir::new("own");
    r.w("usr/share/imvscan/feeds/synth-a.toml", &DEF.replace("ID", "synth-a"));
    admin(&r, "synth-a", None);
    r.w("in/a.ndb", &format!("Noisy.Sig:0:*:{}\nOther.Sig:0:*:{}\n", hex("MARKER-NOISY"), hex("MARKER-OTHER")));
    r.w("etc/imvscan/rules.d/own.ign2", "Noisy.Sig\nNo.Such.Rule\n");
    r.w("tree/noisy.txt", "..MARKER-NOISY..");
    r.w("tree/both.txt", "..MARKER-NOISY..MARKER-OTHER..");
    let (code, _, err) = root_run(&r, &["feeds", "import", "synth-a", r.p("in").to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    let tree = r.p("tree");
    let found = |want: &[&str]| {
        let (code, v, err) = root_run(&r, &["signatures", "compile"]);
        assert_eq!(code, 0, "{err}");
        let (code, s, _) = root_run(&r, &["scan", tree.to_str().unwrap()]);
        assert_eq!(code, 1);
        assert_eq!(detected_names(&s), want);
        v
    };
    let v = found(&["Noisy.Sig", "Noisy.Sig", "Other.Sig"]);
    assert_eq!((&v["exclusions"]["cross_provider_not_applied"], &v["exclusions"]["applied"]), (&1.into(), &0.into()));

    r.w("etc/imvscan/feeds.d/local.toml", "[exclusions]\nscope = \"global\"\n");
    let v = found(&["Other.Sig"]);
    assert_eq!(v["exclusions"]["global_scope_providers"], serde_json::json!(["local"]));
    assert_eq!((&v["exclusions"]["applied_cross_provider"], &v["exclusions"]["unmatched_entries"]), (&1.into(), &1.into()));
    let m: Value = serde_json::from_slice(&fs::read(r.p("var/lib/imvscan/signatures/generations/000002/manifest.json")).unwrap()).unwrap();
    let s = &m["coverage"]["exclusions"]["suppressions"];
    assert_eq!((s.as_array().unwrap().len(), &s[0]["rule_provider"]), (1, &"synth-a".into()));
    assert_eq!(s[0]["excluded_by"], "local:own.ign2:1");

    fs::remove_file(r.p("etc/imvscan/feeds.d/local.toml")).unwrap();
    found(&["Noisy.Sig", "Noisy.Sig", "Other.Sig"]);

    // Nothing else can be set there, and a wrong value is refused; the active generation stays.
    for (text, why) in [
        ("[feed]\n", "only [exclusions] can be set for 'local'"),
        ("[feed]\nenabled = false\n", "only [exclusions] can be set for 'local'"),
        ("[authorization]\nstatus = \"authorized\"\n", "only [exclusions] can be set for 'local'"),
        ("[exclusions]\nscope = \"all\"\n", "exclusions.scope must be provider|global"),
    ] {
        r.w("etc/imvscan/feeds.d/local.toml", text);
        let (code, _, err) = root_run(&r, &["signatures", "compile"]);
        assert!(code == 3 && err.contains(why), "{code} {err}");
    }
    let (code, s, _) = root_run(&r, &["signatures", "status"]);
    assert_eq!((code, &s["current"]), (0, &"000003".into()));
}
