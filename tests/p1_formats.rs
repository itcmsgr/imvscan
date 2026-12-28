// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: P1 signature-format fixtures: valid, malformed and boundary records per format
// Implements: AC-02, ADR-038
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — format fixtures and tests
// =============================================================================
//! P1 signature-format fixtures (AC-02). Synthetic only.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

struct Fx(PrivateDir);
impl Fx {
    fn new(tag: &str) -> Self {
        let r = PrivateDir::new(tag);
        fs::create_dir_all(r.join("rules")).unwrap();
        fs::create_dir_all(r.join("tree")).unwrap();
        fs::create_dir_all(r.join("root")).unwrap();
        Fx(r)
    }
    fn w(&self, rel: &str, d: &[u8]) -> PathBuf {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
        p
    }
    /// With a root of its own: without one the program uses the installed iMVScan or the directories of the user, where only one scan runs at a time.
    fn program(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_imvscan"));
        c.arg("--root").arg(self.0.join("root"));
        c
    }
    fn scan(&self) -> (i32, Value) {
        let o = self.program().args(["scan", "--all", "--rules"]).arg(self.0.join("rules")).arg(self.0.join("tree")).output().unwrap();
        (o.status.code().unwrap(), serde_json::from_slice(&o.stdout).unwrap_or(Value::Null))
    }
    fn coverage(&self) -> Value {
        let o = self.program().args(["rules", "coverage"]).arg(self.0.join("rules")).output().unwrap();
        serde_json::from_slice(&o.stdout).unwrap()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn md5(b: &[u8]) -> String {
    use md5::Digest;
    hex(&md5::Md5::digest(b))
}
fn sha1(b: &[u8]) -> String {
    use sha1::Digest;
    hex(&sha1::Sha1::digest(b))
}
fn sha256(b: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(b))
}

fn rules_of(v: &Value, file: &str) -> Vec<String> {
    let f = v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with(&format!("/{file}"))).unwrap();
    let mut r: Vec<String> =
        f["findings"].as_array().map(|a| a.iter().map(|x| x["rule_name"].as_str().unwrap().to_string()).collect()).unwrap_or_default();
    r.sort();
    r
}

fn src<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["coverage"]["sources"].as_array().unwrap().iter().find(|s| s["source"] == name).unwrap_or_else(|| panic!("{name}"))
}

#[test]
fn hdb_hsb_grammar_and_semantics() {
    let fx = Fx::new("hash");
    let a = b"alpha content";
    let b = b"bravo content!";
    let c = b"charlie";
    fx.w(
        "rules/x.hdb",
        format!(
            "# comment\n{}:{}:H.Md5\n{}:{}:H.Md5Upper\n{}:*:H.AnySize:73\n{}:*:H.AnyNoFL\n{}:{}:H.MaxFL:10:20\n{}:0:H.Zero\n{}:{}:H.HdbSha1\n{}:{}:H.BadLength\n",
            md5(a),
            a.len(),
            md5(a).to_uppercase(),
            a.len(),
            md5(c),
            md5(c),
            md5(a),
            a.len(),
            md5(a),
            sha1(a),
            a.len(),
            "ab".repeat(24),
            a.len()
        )
        .as_bytes(),
    );
    fx.w("rules/y.hsb", format!("{}:{}:H.Sha1\n{}:{}:H.Sha256:51\n", sha1(b), b.len(), sha256(b), b.len()).as_bytes());
    fx.w("tree/a", a);
    fx.w("tree/b", b);
    fx.w("tree/c", c);
    let (code, v) = fx.scan();
    assert_eq!(code, 1);
    assert_eq!(rules_of(&v, "a"), ["H.HdbSha1", "H.Md5", "H.Md5Upper"], "ClamAV reads SHA1 in .hdb too");
    assert_eq!(rules_of(&v, "b"), ["H.Sha1", "H.Sha256"]);
    assert_eq!(rules_of(&v, "c"), ["H.AnySize"], "`*` size with FL 73 matches any size");
    let cv = fx.coverage();
    let x = src(&cv, "x.hdb");
    assert_eq!(x["native_supported"], 4);
    assert_eq!(x["duplicate_aliases"], 1);
    assert_eq!(x["invalid"]["wildcard_size_without_flevel_73"], 1);
    assert_eq!(x["unsupported"]["max_flevel"], 1);
    assert_eq!(x["invalid"]["size"], 1);
    assert_eq!(x["invalid"]["hash_length"], 1, "48 hex digits: no ClamAV algorithm");
    assert_eq!(x["non_rule_lines"], 1);
    assert_eq!(cv["summary"]["reconciled"], true);
}

/// `.hsb` rows in the shapes ClamAV ships (MD5 with MinFL 73, exact size or `*`), plus SHA1
/// and SHA256, matched against self-made files. Semantics checked against ClamAV 1.5.5 run
/// out of process on the same synthetic rows: the algorithm follows the digest length in
/// `.hsb` as in `.hdb`; a wrong size or a near-miss file never matches.
#[test]
fn hsb_md5_sha1_sha256_rows_match_by_digest_and_size() {
    let fx = Fx::new("hsbmd5");
    let a = b"self-made target A, exact-size rows";
    let w = b"self-made target W, any-size rows";
    let mut near = a.to_vec();
    *near.last_mut().unwrap() ^= 1;
    let rows = [
        format!("{}:{}:T.Md5.Fl73:73", md5(a), a.len()),
        format!("{}:{}:T.Md5.NoFl", md5(a), a.len()),
        format!("{}:{}:T.Md5.Upper:73", md5(a).to_uppercase(), a.len()),
        format!("{}:{}:T.Sha1:73", sha1(a), a.len()),
        format!("{}:{}:T.Sha256", sha256(a), a.len()),
        format!("{}:{}:T.Md5.WrongSize:73", md5(a), a.len() + 1),
        format!("{}:{}:T.Sha256.WrongSize", sha256(a), a.len() - 1),
        format!("{}:*:T.Md5.Any:73", md5(w)),
        format!("{}:*:T.Sha1.Any:74", sha1(w)),
        format!("{}:*:T.Sha256.Any:73", sha256(w)),
    ];
    fx.w("rules/t.hsb", (rows.join("\n") + "\n").as_bytes());
    fx.w("tree/a", a);
    fx.w("tree/w", w);
    fx.w("tree/near", &near);
    fx.w("tree/a_longer", &[&a[..], b"!"].concat());
    let (code, v) = fx.scan();
    assert_eq!(code, 1);
    assert_eq!(rules_of(&v, "a"), ["T.Md5.Fl73", "T.Md5.NoFl", "T.Md5.Upper", "T.Sha1", "T.Sha256"]);
    assert_eq!(rules_of(&v, "w"), ["T.Md5.Any", "T.Sha1.Any", "T.Sha256.Any"]);
    assert!(rules_of(&v, "near").is_empty(), "same size, one bit different");
    assert!(rules_of(&v, "a_longer").is_empty(), "wrong size: an exact-size row needs the exact size");
    let cv = fx.coverage();
    let t = src(&cv, "t.hsb");
    assert_eq!(t["native_supported"], 10);
    assert!(t["invalid"].as_object().is_none_or(|m| m.is_empty()), "{t:#}");
}

/// Malformed `.hsb` rows: rejected where ClamAV 1.5.5 rejects them (each with its reason),
/// accepted where ClamAV accepts them, including its lenient number reading.
#[test]
fn hsb_rows_rejected_and_accepted_as_clamav_does() {
    let fx = Fx::new("hsbbad");
    let a = b"self-made target for edge rows";
    let (m, n) = (md5(a), a.len());
    let rows = [
        // Rejected by ClamAV (the whole database, there; this record, here).
        format!("{m}:*:R.StarNoFl"),
        format!("{m}:*:R.StarFl72:72"),
        format!("{m}:*:R.StarFlNotNumber:x"),
        format!("{m}:0:R.SizeZero"),
        format!("{m}:4294967295:R.SizeMax"),
        format!("{m}:{n} :R.SizeTrailingSpace"),
        format!("{m}:-{n}:R.SizeNegative"),
        format!("{m}:0x{n:x}:R.SizeHex"),
        format!(" {m}:{n}:R.HashLeadingSpace"),
        format!("{m} :{n}:R.HashTrailingSpace"),
        format!("{}:{n}:R.Len30", &m[..30]),
        format!("{}:{n}:R.Len48", "ab".repeat(24)),
        format!("{m}:{n}"),
        format!("{m}:{n}:R.Six:73:999:1"),
        format!("{m}:{n}:"),
        // Accepted by ClamAV (and matching).
        format!("{m}:+{n}:A.SizePlus"),
        format!("{m}: {n}:A.SizeLeadingSpace"),
        format!("{m}:000{n}:A.SizeLeadingZeros"),
        format!("{m}:{n}:A.FlNotNumber:x"),
        format!("{m}:*:A.StarFl73Suffix:73x"),
        format!("{m}:*:A.StarFlSpace: 73"),
        // A MaxFL bound: not loaded here (counted unsupported), whatever its text.
        format!("{m}:{n}:U.MaxFl:1:999"),
        format!("{m}:{n}:U.MaxFlNotNumber:1:x"),
    ];
    fx.w("rules/e.hsb", (rows.join("\n") + "\n").as_bytes());
    fx.w("tree/a", a);
    let (code, v) = fx.scan();
    assert_eq!(code, 1);
    assert_eq!(
        rules_of(&v, "a"),
        ["A.FlNotNumber", "A.SizeLeadingSpace", "A.SizeLeadingZeros", "A.SizePlus", "A.StarFl73Suffix", "A.StarFlSpace"]
    );
    let cv = fx.coverage();
    let e = src(&cv, "e.hsb");
    assert_eq!(e["native_supported"], 6);
    assert_eq!(e["invalid"]["wildcard_size_without_flevel_73"], 3);
    assert_eq!(e["invalid"]["size"], 5);
    assert_eq!(e["invalid"]["hash_hex"], 2);
    assert_eq!(e["invalid"]["hash_length"], 2);
    assert_eq!(e["invalid"]["field_count"], 2);
    assert_eq!(e["invalid"]["empty_name"], 1);
    assert_eq!(e["unsupported"]["max_flevel"], 2);
    assert_eq!(cv["summary"]["reconciled"], true);
}

#[test]
fn lmd_hash_and_hex_files() {
    let fx = Fx::new("lmd");
    let a = b"<?php eval(base64_decode('synthetic')); ?>";
    let b = b"synthetic sha256 target";
    fx.w("rules/md5v2.dat", format!("{}:{}:{{MD5}}php.synthetic.1\n", md5(a), a.len()).as_bytes());
    fx.w(
        "rules/sha256v2.dat",
        format!("{}:{}:{{SHA256}}php.synthetic.2\n{}:{}:{{SHA256}}bad.len\n", sha256(b), b.len(), md5(b), b.len()).as_bytes(),
    );
    fx.w(
        "rules/hex.dat",
        format!(
            "{}:{{HEX}}php.synthetic.3\n{}??{}:{{HEX}}php.synthetic.4\n6576616c28(61|62):{{HEX}}php.alt.5\n",
            hex(b"eval(base64"),
            hex(b"<?"),
            hex(b"hp")
        )
        .as_bytes(),
    );
    fx.w("rules/custom.hex.dat", format!("{}:{{HEX}}custom.synthetic.6\n", hex(b"synthetic')")).as_bytes());
    fx.w("tree/a.php", a);
    fx.w("tree/b.txt", b);
    let (code, v) = fx.scan();
    assert_eq!(code, 1);
    assert_eq!(rules_of(&v, "a.php"), ["{HEX}custom.synthetic.6", "{HEX}php.synthetic.3", "{HEX}php.synthetic.4", "{MD5}php.synthetic.1"]);
    assert_eq!(rules_of(&v, "b.txt"), ["{SHA256}php.synthetic.2"]);
    let cv = fx.coverage();
    assert_eq!(src(&cv, "sha256v2.dat")["invalid"]["hash_length"], 1);
    assert_eq!(src(&cv, "hex.dat")["unsupported"]["alternation"], 1);
    assert_eq!(src(&cv, "hex.dat")["format"], "lmd_hex");
    assert_eq!(cv["summary"]["reconciled"], true);
}

#[test]
fn ndb_targets_offsets_and_wildcards_end_to_end() {
    let fx = Fx::new("ndb");
    let lines = [
        format!("N.Any:0:*:{}", hex(b"MARKER-A")),
        format!("N.Star:*:*:{}*{}", hex(b"HEAD"), hex(b"TAIL")),
        format!("N.Abs:0:4:{}", hex(b"XYZW")),
        format!("N.AbsMiss:0:5:{}", hex(b"XYZW")),
        format!("N.Eof:0:EOF-4:{}", hex(b"TAIL")),
        format!("N.Range:0:*:{}{{2-3}}{}", hex(b"GA"), hex(b"P!")),
        format!("N.PE:1:*:{}", hex(b"MARKER-A")),
        format!("N.EP:0:EP+0:{}", hex(b"MARKER-A")),
        format!("N.Class:0:*:{}(B){}", hex(b"MA"), hex(b"RK")),
        "N.Bad:0:*:4142ZZ".to_string(),
        "N.T99:99:*:41424344".to_string(),
    ];
    fx.w("rules/x.ndb", (lines.join("\n") + "\n").as_bytes());
    fx.w("tree/f1", b"....XYZW HEAD ..MARKER-A.. GA..P! TAIL");
    fx.w("tree/f2", b"TAIL then HEAD"); // order wrong for N.Star; EOF-4 is "HEAD"
    let (code, v) = fx.scan();
    assert_eq!(code, 1);
    assert_eq!(rules_of(&v, "f1"), ["N.Abs", "N.Any", "N.Eof", "N.Range", "N.Star"]);
    assert_eq!(rules_of(&v, "f2"), Vec::<String>::new());
    let cv = fx.coverage();
    let x = src(&cv, "x.ndb");
    assert_eq!(x["native_supported"], 6);
    assert_eq!(x["unsupported"]["target_type_1_pe"], 1);
    assert_eq!(x["unsupported"]["offset_executable"], 1);
    assert_eq!(x["unsupported"]["char_class"], 1);
    assert_eq!(x["invalid"]["hex"], 1);
    assert_eq!(x["invalid"]["target_type"], 1);
}

#[test]
fn provenance_preserved_across_duplicate_formats() {
    // The same body signature from .ndb and LMD hex: one compiled signature, both identities reported.
    let fx = Fx::new("dup");
    fx.w("rules/a.ndb", format!("Same.Ndb:0:*:{}\n", hex(b"DUPLICATE")).as_bytes());
    fx.w("rules/hex.dat", format!("{}:{{HEX}}same.lmd\n", hex(b"DUPLICATE")).as_bytes());
    fx.w("tree/f", b"xxDUPLICATExx");
    let (code, v) = fx.scan();
    assert_eq!(code, 1);
    assert_eq!(rules_of(&v, "f"), ["Same.Ndb", "{HEX}same.lmd"]);
    assert_eq!(v["rules"]["unique_body_signatures"], 1);
}

#[test]
fn deferred_formats_and_containers_are_counted() {
    let fx = Fx::new("deferred");
    fx.w("rules/x.ign2", b"# c\nSome.Sig\nOther.Sig:00112233445566778899aabbccddeeff\n");
    fx.w("rules/x.cdb", b"C.1:CL_TYPE_ZIP:*:*:*:*:*:*:*:*\n");
    fx.w("rules/csig.dat", b"aa||bb:{CSIG}x\n");
    fx.w("rules/main.cvd", b"ClamAV-VDB:fake header");
    fx.w("rules/readme.txt", b"not a signature file");
    let cv = fx.coverage();
    // .ign2 is an exclusion list (ADR-041), not deferred: its entries are counted separately.
    assert_eq!(src(&cv, "x.ign2")["exclusion_entries"], 2);
    assert_eq!(cv["coverage"]["exclusions"]["unmatched_entries"], 2);
    assert_eq!(src(&cv, "x.ign2")["non_rule_lines"], 1);
    assert_eq!(src(&cv, "x.cdb")["unsupported"]["format_deferred_cdb"], 1);
    assert_eq!(src(&cv, "csig.dat")["unsupported"]["format_deferred_lmd_csig"], 1);
    assert_eq!(src(&cv, "main.cvd")["unsupported"]["container_not_extracted"], 1);
    assert_eq!(cv["coverage"]["ignored_files"][0], "readme.txt");
    assert_eq!(cv["coverage"]["by_format"]["ign2"]["rules_received"], 0);
    assert_eq!(cv["coverage"]["by_format"]["ign2"]["exclusion_entries"], 2);
    assert_eq!(cv["coverage"]["by_provider"]["local"]["rules_supported"], 0);
    assert_eq!(cv["summary"]["reconciled"], true);
}

#[test]
fn yara_partial_source_keeps_valid_rules_and_blocks_includes() {
    let fx = Fx::new("yara");
    fx.w(
        "rules/mixed.yar",
        b"rule Good_One { strings: $a = \"SYNTH_GOOD\" condition: $a }\n\
          rule Bad_One { condition: undefined_thing }\n\
          private rule Good_Two { strings: $b = \"SYNTH_TWO\" condition: $b }\n",
    );
    fx.w("rules/mod.yar", b"import \"cuckoo\"\nrule Needs_Module { condition: cuckoo.network.host(/x/) }\n");
    let secret = fx.w("outside.yar", b"rule Included { condition: true }\n");
    fx.w("rules/inc.yar", format!("include \"{}\"\nrule After_Include {{ condition: false }}\n", secret.display()).as_bytes());
    fx.w("tree/f", b"..SYNTH_GOOD..");
    let (code, v) = fx.scan();
    assert_eq!(code, 1, "{v:#}");
    assert_eq!(rules_of(&v, "f"), ["Good_One"]);
    let cv = fx.coverage();
    let m = src(&cv, "mixed.yar");
    assert_eq!(m["physical_lines"], 3);
    assert_eq!(m["native_supported"], 2, "valid rules of a partly broken source are kept");
    assert_eq!(m["invalid"]["yara_compile_error"], 1);
    assert_eq!(src(&cv, "mod.yar")["unsupported"]["yara_unknown_module"], 1);
    let inc = src(&cv, "inc.yar");
    // The include is refused (error recorded); the rule after it still compiles. The included
    // file's `condition: true` rule would have matched every file — only Good_One matched above.
    assert_eq!(inc["native_supported"], 1, "After_Include only");
    assert!(inc["error"].as_str().unwrap().to_lowercase().contains("include"), "{inc:#}");
    assert_eq!(cv["summary"]["reconciled"], true);
}

#[test]
fn findings_carry_provider() {
    let fx = Fx::new("prov");
    fx.w("rules/a.ndb", format!("P.1:0:*:{}\n", hex(b"PROVIDER-X")).as_bytes());
    fx.w("tree/f", b"PROVIDER-X");
    let (_, v) = fx.scan();
    assert_eq!(v["files"][0]["findings"][0]["provider"], "local");
    assert_eq!(v["counts"]["detections_by_provider"]["local"], 1);
    let _ = Path::new("");
}
