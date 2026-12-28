// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Rule sets: signature policy with keys and signatures made by GnuPG, integrity, version, archive and installation
// Implements: ADR-037, ADR-048
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — test cases with throwaway keys
// =============================================================================
//! The files in tests/fixtures/release-key are public keys and signatures of keys that GnuPG 2.4
//! made for this test; their private keys were deleted. The other tests make a key in memory.

use std::path::{Path, PathBuf};

use imvscan::platform::paths::Paths;
use imvscan::ruleset::openpgp::{Signer, read_keys, verify};
use imvscan::ruleset::{self, RuleSetError, Step, Trust, Version};
use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::types::KeyDetails;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;
#[path = "support/rule_set.rs"]
mod rule_set;
use rule_set::{Key, RULES, Set, armored, entries, key, noon, now, source, stolen, tar, with_revocation};

const Y2026_SEP: u32 = 1_788_220_800;
const Y2027_JUL: u32 = 1_814_400_000;

fn fixture(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/release-key").join(name)).unwrap()
}

fn main_key() -> String {
    fixture("fingerprint").trim().to_ascii_lowercase()
}

fn check(sig: &str, key_files: &[&str], now: u32) -> Result<Signer, String> {
    let mut keys = Vec::new();
    for k in key_files {
        keys.extend(read_keys(&fixture(k), &main_key())?);
    }
    verify(fixture("signed.txt").as_bytes(), &fixture(sig), &keys, now).map_err(|r| r.text)
}

#[test]
fn signatures_of_gnupg_and_the_key_policy() {
    let good = |sig: &str, keys: &[&str], now| {
        let r = check(sig, keys, now).unwrap_or_else(|e| panic!("{sig} with {keys:?}: {e}"));
        assert_eq!(r.main_key, main_key());
        assert_ne!(r.signing_key, r.main_key);
    };
    let bad = |sig: &str, keys: &[&str], now, want: &str| {
        let e = check(sig, keys, now).expect_err(&format!("{sig} with {keys:?} was accepted"));
        assert!(e.contains(want), "{sig} with {keys:?}: {e}");
    };
    good("good.asc", &["key.asc"], Y2026_SEP);
    good("sha512.asc", &["key.asc"], Y2026_SEP);
    // The key has expired since then; the signature was made before.
    good("good.asc", &["key.asc"], Y2027_JUL);
    // A longer life or a new signing key reaches the program with the key file of the set.
    good("late.asc", &["key.asc", "key-extended.asc"], Y2027_JUL);
    good("late.asc", &["key-extended.asc", "key.asc"], Y2027_JUL);
    good("new-subkey.asc", &["key.asc", "key-new-subkey.asc"], Y2026_SEP);
    // Replaced, not stolen: what it signed before stays good.
    good("good.asc", &["key.asc", "key-subkey-superseded.asc"], Y2026_SEP);

    bad("late.asc", &["key.asc"], Y2027_JUL, "signing key had expired");
    bad("late.asc", &["key-extended.asc", "key-subkey-superseded.asc"], Y2027_JUL, "is revoked");
    bad("new-subkey.asc", &["key.asc"], Y2026_SEP, "does not belong to the release key");
    for keys in [
        ["key.asc", "key-subkey-stolen.asc"],
        ["key-subkey-stolen.asc", "key.asc"],
        ["key-main-revoked.asc", "key.asc"],
        ["key.asc", "key-main-revoked.asc"],
    ] {
        bad("good.asc", &keys, Y2026_SEP, "is revoked");
    }
    bad("other-key.asc", &["key.asc"], Y2026_SEP, "does not belong to the release key");
    bad("rsa.asc", &["key.asc"], Y2026_SEP, "does not belong to the release key");
    bad("good.asc", &["key-other.asc"], Y2026_SEP, "does not hold the release key");
    bad("sha384.asc", &["key.asc"], Y2026_SEP, "not permitted");
    bad("text.asc", &["key.asc"], Y2026_SEP, "not permitted");
    bad("expiring.asc", &["key.asc"], Y2026_SEP, "has expired");
    bad("good.asc", &["key.asc"], 1_767_300_000, "from the future");
    bad("key.asc", &["key.asc"], Y2026_SEP, "cannot be read");
    bad("signed.txt", &["key.asc"], Y2026_SEP, "cannot be read");

    // The main key itself had expired; only a longer life on record makes the signature good.
    let short = |files: &[&str]| {
        let fpr = fixture("short-fingerprint").trim().to_ascii_lowercase();
        let keys: Vec<_> = files.iter().flat_map(|f| read_keys(&fixture(f), &fpr).unwrap()).collect();
        verify(fixture("signed.txt").as_bytes(), &fixture("short.asc"), &keys, Y2026_SEP)
    };
    assert!(short(&["key-short.asc"]).unwrap_err().text.contains("the release key had expired"));
    short(&["key-short.asc", "key-short-extended.asc"]).unwrap();

    // RSA is refused also when it is the main key.
    let rsa = fixture("key-rsa.asc");
    let fpr = SignedPublicKey::from_string(&rsa).unwrap().0.fingerprint().to_string();
    let e = verify(fixture("signed.txt").as_bytes(), &fixture("rsa.asc"), &read_keys(&rsa, &fpr).unwrap(), Y2026_SEP).unwrap_err().text;
    assert!(e.contains("signature is wrong"), "{e}");

    let keys = read_keys(&fixture("key.asc"), &main_key()).unwrap();
    let e = verify(b"Signed test text of iMVScan!\n", &fixture("good.asc"), &keys, Y2026_SEP).unwrap_err().text;
    assert!(e.contains("the signature is wrong"), "{e}");
}

/// Damaged key and signature files give an error, never a panic and never "good".
#[test]
fn damaged_key_and_signature_files() {
    let (sig, key) = (fixture("good.asc"), fixture("key-new-subkey.asc"));
    let data = fixture("signed.txt");
    let mut seed = 1u64;
    let mut next = |n: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % n
    };
    for _ in 0..500 {
        let (mut s, mut k) = (sig.clone().into_bytes(), key.clone().into_bytes());
        let t = if next(2) == 0 { &mut s } else { &mut k };
        match next(3) {
            0 => t.truncate(next(t.len())),
            _ => {
                for _ in 0..=next(3) {
                    let i = next(t.len());
                    t[i] = b"ABCxyz019+/=\n"[next(13)];
                }
            }
        }
        let (s, k) = (String::from_utf8(s).unwrap(), String::from_utf8(k).unwrap());
        if let Ok(keys) = read_keys(&k, &main_key())
            && let Ok(who) = verify(data.as_bytes(), &s, &keys, Y2026_SEP)
        {
            assert_eq!(who.main_key, main_key());
        }
    }
}

// ---- Sets signed with a key in memory -----------------------------------------------------------

fn open(data: &[u8]) -> std::fs::File {
    let d = PrivateDir::new("ruleset-archive");
    let p = d.join("a.tar.gz");
    std::fs::write(&p, data).unwrap();
    std::fs::File::open(&p).unwrap()
}

fn install(p: &Paths, k: &Key, archive: &[u8]) -> (Result<ruleset::Installed, RuleSetError>, Vec<Step>) {
    let mut steps = Vec::new();
    let r = ruleset::install(p, &k.trust, None, open(archive), &mut |s| steps.push(s));
    (r, steps)
}

fn root() -> (PrivateDir, Paths) {
    let d = PrivateDir::new("ruleset");
    let p = Paths::resolve(Some(&d.join("")), false).unwrap();
    (d, p)
}

const KNOWN: &str = "known-keys.json";

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> =
        std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    // Beside the sets; see a_revocation_counts_for_ever.
    v.retain(|n| n != KNOWN);
    v.sort();
    v
}

fn put(dir: &Path, set: &Set) {
    for (n, d) in set {
        std::fs::create_dir_all(dir.join(n).parent().unwrap()).unwrap();
        std::fs::write(dir.join(n), d).unwrap();
    }
}

#[test]
fn install_replaces_only_by_a_newer_good_set() {
    let (_d, p) = root();
    let k = key(1);
    let archive = |v: &str| tar(&entries(&k.set(v, "0.3.0", RULES)));
    let (r, steps) = install(&p, &k, &archive("20270115.2"));
    let r = r.unwrap();
    assert_eq!((r.version.to_string().as_str(), r.version.date().as_str()), ("20270115.2", "2027-01-15"));
    assert_eq!(steps, [Step::Signature, Step::Integrity]);
    assert!(!r.path.join("README").exists());
    assert_eq!(ruleset::verify_dir(&r.path, &k.trust).unwrap().unwrap().version, r.version);

    for v in ["20270115.2", "20270115.1", "20261231.9"] {
        let (r, steps) = install(&p, &k, &archive(v));
        assert_eq!(r.unwrap_err(), RuleSetError::NotNewer { offered: v.into(), installed: "20270115.2".into() });
        assert_eq!(steps, [Step::Signature]);
    }
    // 10 is more than 2: numbers, not text.
    install(&p, &k, &archive("20270115.10")).0.unwrap();
    assert_eq!(names(&p.rule_sets), ["20270115.10"]);

    // A damaged installed set does not block its own repair.
    std::fs::write(p.rule_sets.join("20270115.10/signatures/a/x.yar"), "rule a { condition: true }").unwrap();
    let d = ruleset::Sets::with(&p, &k.trust);
    assert!(d.best().is_none());
    assert_eq!(d.refused().next().unwrap().1.state(), "damaged");
    install(&p, &k, &archive("20270115.10")).0.unwrap();
    assert!(ruleset::Sets::with(&p, &k.trust).best().is_some());
    // Another version than the one that was asked for, although its signature is good.
    let other = ruleset::install(&p, &k.trust, Version::parse("20270115.12"), open(&archive("20270115.11")), &mut |_| {});
    assert_eq!(other.unwrap_err().state(), "archive_refused");
    assert_eq!(names(&p.rule_sets), ["20270115.10"]);

    // The rules of the program package and of the package imvscan-rules count too.
    let (_d, p) = root();
    std::fs::create_dir_all(p.baseline_set.parent().unwrap()).unwrap();
    std::fs::write(&p.baseline_set, r#"{"version": "20270201.1"}"#).unwrap();
    assert_eq!(install(&p, &k, &archive("20270115.10")).0.unwrap_err().state(), "not_newer");
    put(&p.share_rules, &k.set("20270301.1", "0.3.0", RULES));
    assert_eq!(ruleset::newest_installed(&p, &k.trust), Version::parse("20270301.1"));
    assert_eq!(install(&p, &k, &archive("20270201.2")).0.unwrap_err().state(), "not_newer");
    assert!(names(&p.rule_sets).is_empty());
}

#[test]
fn a_bad_archive_changes_nothing() {
    let (_d, p) = root();
    let (k, other) = (key(1), key(2));
    install(&p, &k, &tar(&entries(&k.set("20270115.1", "0.3.0", RULES)))).0.unwrap();
    let before = names(&p.rule_sets);
    let good = k.set("20270116.1", "0.3.0", RULES);
    let with = |f: &dyn Fn(&mut Set)| {
        let mut s = good.clone();
        f(&mut s);
        tar(&entries(&s))
    };
    let raw = |name: &str, kind: u8| {
        let mut e = entries(&good);
        e.push((name.into(), Vec::new(), kind));
        tar(&e)
    };
    let whole = tar(&entries(&good));
    let mut flipped = whole.clone();
    let end = flipped.len() - 6;
    flipped[end] ^= 1;
    let list = |files: &[(&str, &str)], v: &str| tar(&entries(&k.set(v, "0.3.0", files)));
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("no signature", with(&|s| drop(s.remove(ruleset::SIGNATURE))), "signature_refused"),
        ("no list", with(&|s| drop(s.remove(ruleset::MANIFEST))), "signature_refused"),
        ("no key", with(&|s| drop(s.remove(ruleset::KEY))), "signature_refused"),
        ("signed by another key", tar(&entries(&other.set("20270116.1", "0.3.0", RULES))), "signature_refused"),
        (
            "signature of another key, our key file",
            with(&|s| drop(s.insert(ruleset::SIGNATURE.into(), other.sign(&s[ruleset::MANIFEST], noon("20270116.1")).into_bytes()))),
            "signature_refused",
        ),
        ("changed list", with(&|s| s.get_mut(ruleset::MANIFEST).unwrap().push(b' ')), "signature_refused"),
        ("changed rule", with(&|s| drop(s.insert("signatures/a/x.yar".into(), b"rule b { condition: false }".to_vec()))), "damaged"),
        ("missing rule", with(&|s| drop(s.remove("signatures/a/x.yar"))), "damaged"),
        ("file that is not in the list", with(&|s| drop(s.insert("signatures/a/y.yar".into(), Vec::new()))), "damaged"),
        ("needs a newer program", tar(&entries(&k.set("20270116.1", "99.0.0", RULES))), "program_too_old"),
        ("version is not a date", list(RULES, "20271301.1"), "damaged"),
        ("file outside signatures", list(&[("feeds/a.toml", "")], "20270116.1"), "damaged"),
        ("empty set", list(&[], "20270116.1"), "damaged"),
        ("path upwards", raw("top/usr/share/imvscan-rules/../../../etc/x", b'0'), "archive_refused"),
        ("same file twice", raw("top/usr/share/imvscan-rules/rule-set.json", b'0'), "archive_refused"),
        ("symbolic link", raw("top/usr/share/imvscan-rules/signatures/a/l", b'2'), "archive_refused"),
        ("hard link", raw("top/x", b'1'), "archive_refused"),
        ("cut off", whole[..whole.len() / 2].to_vec(), "archive_refused"),
        ("checksum of the gzip stream", flipped, "archive_refused"),
        ("not an archive", b"<html>not found</html>".to_vec(), "archive_refused"),
        ("empty file", Vec::new(), "archive_refused"),
    ];
    for (name, archive, want) in cases {
        let (r, steps) = install(&p, &k, &archive);
        let e = r.err().unwrap_or_else(|| panic!("{name}: accepted"));
        assert_eq!(e.state(), want, "{name}: {e}");
        assert!(!steps.contains(&Step::Integrity), "{name}");
        assert_eq!(names(&p.rule_sets), before, "{name}");
    }
    // The same archive without a fault.
    install(&p, &k, &whole).0.unwrap();
}

#[test]
fn an_archive_that_unpacks_to_more_than_the_limit_is_refused() {
    let (_d, p) = root();
    let e = vec![("top/big".to_string(), vec![0u8; (16 << 20) + 1], b'0')];
    assert_eq!(install(&p, &key(1), &tar(&e)).0.unwrap_err().state(), "archive_refused");
    let e: Vec<_> = (0..5).map(|i| (format!("top/{i}"), vec![0u8; 16 << 20], b'0')).collect();
    assert_eq!(install(&p, &key(1), &tar(&e)).0.unwrap_err().state(), "archive_refused");
}

#[test]
fn a_set_in_a_directory() {
    let (d, _) = root();
    let k = key(1);
    let dir: PathBuf = d.join("set");
    assert!(ruleset::verify_dir(&dir, &k.trust).unwrap().is_none());
    put(&dir, &k.set("20270115.1", "0.3.0", RULES));
    let v = ruleset::verify_dir(&dir, &k.trust).unwrap().unwrap();
    assert_eq!(v.set.files.len(), RULES.len());
    assert_eq!(v.signer.signed_at, noon("20270115.1"));
    let state = || ruleset::verify_dir(&dir, &k.trust).unwrap_err().state();

    std::fs::write(dir.join("signatures/extra"), "").unwrap();
    assert_eq!(state(), "damaged");
    std::fs::remove_file(dir.join("signatures/extra")).unwrap();
    // A link to the same content is not the file.
    std::fs::rename(dir.join("signatures/a/x.yar"), d.join("x.yar")).unwrap();
    std::os::unix::fs::symlink(d.join("x.yar"), dir.join("signatures/a/x.yar")).unwrap();
    assert_eq!(state(), "damaged");
    std::fs::remove_file(dir.join(ruleset::SIGNATURE)).unwrap();
    assert_eq!(state(), "signature_refused");
}

fn signed_by(k: &Key, version: &str) -> Vec<u8> {
    tar(&entries(&k.set(version, "0.3.0", RULES)))
}

/// A revocation that came with one accepted set refuses the stolen key for ever, also when a later set of the thief
/// brings the old key file.
#[test]
fn a_revocation_counts_for_ever() {
    let (d, p) = root();
    let (thief, owner) = stolen(3);
    let refused = |v: &str| {
        let (r, steps) = install(&p, &thief, &signed_by(&thief, v));
        let e = r.unwrap_err();
        assert!(e.state() == "revoked" && steps.is_empty() && e.to_string().contains("is revoked"), "{v}: {e}");
    };
    install(&p, &thief, &signed_by(&thief, "20270110.1")).0.unwrap();
    // The thief's set is not newer than the owner's, whatever its version is.
    install(&p, &thief, &signed_by(&thief, "20270113.1")).0.unwrap();
    install(&p, &owner, &signed_by(&owner, "20270111.1")).0.unwrap();
    assert_eq!(ruleset::newest_installed(&p, &owner.trust), Version::parse("20270111.1"));
    refused("20270113.2");
    // The set with the revocation is gone, and the next one does not repeat it.
    let mut all = owner.pair.to_public_key();
    let quiet = Key { public: armored(&all), ..stolen(3).1 };
    install(&p, &quiet, &signed_by(&quiet, "20270114.1")).0.unwrap();
    assert_eq!(names(&p.rule_sets), ["20270114.1"]);
    refused("20270115.1");
    std::fs::remove_dir_all(p.rule_sets.join("20270114.1")).unwrap();
    refused("20270115.1");
    // A set in the package directory is judged with the same list.
    put(&p.share_rules, &thief.set("20270115.1", "0.3.0", RULES));
    assert_eq!(ruleset::Sets::with(&p, &thief.trust).refused().next().unwrap().1.state(), "revoked");
    std::fs::remove_dir_all(&p.share_rules).unwrap();

    // A revocation that the main key did not sign is not kept: the owner's key goes on.
    all = with_revocation(&all, &key(4).pair, 1);
    let forged = Key { public: armored(&all), ..stolen(3).1 };
    install(&p, &forged, &signed_by(&forged, "20270116.1")).0.unwrap();
    install(&p, &quiet, &signed_by(&quiet, "20270117.1")).0.unwrap();

    // Damaged or missing: an error, never a start without it.
    let f = p.rule_sets.join(KNOWN);
    let good = std::fs::read_to_string(&f).unwrap();
    let whole = |s: &str| std::fs::write(&f, s).unwrap();
    let changed = good.replacen("\"from\": null", "\"from\": 4000000000", 1);
    assert_ne!(changed, good);
    for bad in [Some(""), Some(&good[..good.len() / 2]), Some(&changed), None] {
        match bad {
            Some(s) => whole(s),
            None => std::fs::remove_file(&f).unwrap(),
        }
        for k in [&thief, &quiet] {
            let e = install(&p, k, &signed_by(k, "20270118.1")).0.unwrap_err();
            assert_eq!(e.state(), "key_list_damaged");
            // Without the list an old program accepts the stolen key again: the new program comes first.
            let e = e.to_string();
            let at = |s: &str| e.find(s).unwrap_or_else(|| panic!("no '{s}': {e}"));
            assert!(at("First install the newest version of imvscan") < at(&format!("Only then remove {}", p.rule_sets.display())), "{e}");
        }
        let s = ruleset::Sets::with(&p, &quiet.trust);
        assert!(s.best().is_none() && s.problem.is_some());
        assert!(s.remember(&p).is_ok() && std::fs::read_to_string(&f).ok().as_deref() == bad, "it is not repaired silently");
    }
    whole(&good);
    // Only not readable: nobody is told to remove it. Root reads it all the same.
    let mode = |m| std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
    mode(0o000);
    if std::fs::read(&f).is_err() {
        let e = install(&p, &quiet, &signed_by(&quiet, "20270118.1")).0.unwrap_err();
        assert_eq!(e.state(), "key_list_damaged");
        let e = e.to_string();
        assert!(e.contains("correct the permissions") && e.contains("Do not remove") && !e.contains("Only then"), "{e}");
    }
    mode(0o640);
    install(&p, &quiet, &signed_by(&quiet, "20270118.1")).0.unwrap();
    refused("20270119.1");
    drop(d);
}

/// The signer chooses the version and the time of the signature: only together with a near date they are accepted.
#[test]
fn version_and_signature_are_from_the_same_days() {
    let (_d, p) = root();
    let k = key(1);
    let day = 86_400;
    let t = noon("20270115.1");
    for (v, time) in [("20270115.1", t - 4 * day), ("20270115.1", t + 4 * day), ("99991231.1", t), ("20260201.1", t)] {
        let (r, steps) = install(&p, &k, &tar(&entries(&k.set_at(v, "0.3.0", RULES, time))));
        let e = r.unwrap_err();
        assert!(e.state() == "signature_refused" && e.to_string().contains("more than 3 days apart"), "{v}: {e}");
        assert!(steps.is_empty() && names(&p.rule_sets).is_empty(), "{v}");
    }
    install(&p, &k, &tar(&entries(&k.set_at("20270115.1", "0.3.0", RULES, t - 3 * day)))).0.unwrap();
    install(&p, &k, &tar(&entries(&k.set_at("20270115.2", "0.3.0", RULES, t + 3 * day)))).0.unwrap();
}

/// Directories of killed runs are removed by the next one, also if it brings nothing.
#[test]
fn leftovers_of_killed_runs_are_removed() {
    let (_d, p) = root();
    let k = key(1);
    for n in [".staging-20270110.1-7/signatures/a", ".staging-20270111.1-8"] {
        std::fs::create_dir_all(p.rule_sets.join(n)).unwrap();
    }
    std::fs::write(p.rule_sets.join(".staging-20270110.1-7/signatures/a/x.yar"), "x").unwrap();
    assert!(install(&p, &k, b"x").0.is_err());
    assert!(names(&p.rule_sets).is_empty());
}

/// The archive of packaging/rules.py: run by hand with IMVSCAN_RULES_DIR, which holds the archive and the
/// throwaway key (fingerprint, release-key.asc) that signed its set.
#[test]
#[ignore = "needs the output of packaging/rules.py"]
fn archive_of_the_generator() {
    let dir = PathBuf::from(std::env::var_os("IMVSCAN_RULES_DIR").expect("IMVSCAN_RULES_DIR"));
    let text = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap();
    let fpr = text("fingerprint").lines().rfind(|l| !l.starts_with('#')).unwrap().to_string();
    let trust = Trust::new(&fpr, &text("release-key.asc"), now());
    let archive = names(&dir).into_iter().find(|n| n.ends_with(".tar.gz")).unwrap();
    let (_d, p) = root();
    let r = ruleset::install(&p, &trust, None, std::fs::File::open(dir.join(&archive)).unwrap(), &mut |_| {}).unwrap();
    assert!(archive.contains(&r.version.to_string()));
    assert_eq!(ruleset::newest_installed(&p, &trust), Some(r.version));
}

/// Entries of sources that contradict each other or the files: the set is refused.
#[test]
fn wrong_entries_of_sources_are_refused() {
    let k = key(1);
    let (d, _) = root();
    let v = "20270115.1";
    let good = || source("a", v, "2027-01-15", "2027-04-15");
    let with = |name: &str, value: serde_json::Value| {
        let mut s = good();
        s[name] = value;
        vec![s]
    };
    let cases = [
        (vec![good()], None),
        (vec![good(), good()], Some("named twice")),
        (vec![good(), source("b", v, "2027-01-15", "2027-04-15")], Some("not those of the files")),
        (vec![source("b", v, "2027-01-15", "2027-04-15")], Some("not those of the files")),
        (with("withdrawn", "x".into()), Some("not those of the files")),
        (with("withdrawn", " ".into()), Some("not permitted")),
        (with("withdrawn", "a\u{1b}[31m".into()), Some("not permitted")),
        (with("revision", "main".into()), Some("not permitted")),
        (with("checked_at", "2026-02-30".into()), Some("not YYYY-MM-DD")),
        (with("valid_until", "2027-01-14".into()), Some("before its check")),
        (with("since", "20270116.1".into()), Some("later version")),
        (with("more", 1.into()), Some("unknown field")),
    ];
    for (n, (sources, want)) in cases.into_iter().enumerate() {
        let dir = d.join(format!("set-{n}"));
        put(&dir, &k.set_of(v, "0.3.0", RULES, noon(v), &sources));
        match (ruleset::verify_dir(&dir, &k.trust), want) {
            (Ok(Some(_)), None) => {}
            (Err(e), Some(w)) if e.to_string().contains(w) => {}
            (r, w) => panic!("case {n}, expected {w:?}: {:?}", r.map(|v| v.is_some())),
        }
    }
}

#[test]
fn versions() {
    for bad in [
        "",
        "20270115",
        "20270115.",
        "20270115.0",
        "20270115.01",
        "2027115.1",
        "20270230.1",
        "20270115.1.1",
        "20270115.99999",
        "+2027011.1",
        "00270115.1",
    ] {
        assert!(Version::parse(bad).is_none(), "{bad}");
    }
    assert!(Version::parse("20270115.10") > Version::parse("20270115.9"));
}

/// A build with no release key refuses signed sets. With a key, fingerprint and key file agree.
#[test]
fn release_key_of_this_build() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/release-key");
    match Trust::release() {
        Err(e) => {
            assert_eq!(e, RuleSetError::NoReleaseKey);
            assert!(!std::fs::read_to_string(dir.join("release-key.asc")).unwrap().contains("BEGIN PGP"));
        }
        Ok(_) => {
            let f = std::fs::read_to_string(dir.join("fingerprint")).unwrap();
            let f = f.lines().find(|l| !l.starts_with('#')).unwrap().trim().to_ascii_lowercase();
            read_keys(&std::fs::read_to_string(dir.join("release-key.asc")).unwrap(), &f).unwrap();
        }
    }
}
