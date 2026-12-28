// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Logical signatures: operators, modifiers, target description, unsupported and malformed records, limits, comparison with a direct evaluation
// Implements: ADR-038, ADR-014, SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — tests with synthetic rules and files
// =============================================================================
//! ClamAV logical signatures (`.ldb`). Every rule and every file here is synthetic and harmless.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use imvscan::signatures::body::{BodyBuilders, BodySet, HIT_BUDGET, MatchScratch, WORK_BUDGET};
use imvscan::signatures::logical::{EVAL_BUDGET, MAX_DEPTH, MAX_EXPRESSION, parse_ldb};
use imvscan::signatures::{Format, RuleTable, SourceCoverage, ndb};
use serde_json::Value;

#[path = "support/private_dir.rs"]
mod private_dir;
use private_dir::PrivateDir;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Rules for the bytes of a file, loaded from `.ldb` lines (and `.ndb` lines).
struct Rules {
    cov: SourceCoverage,
    meta: RuleTable,
    raw: BodySet,
    text: BodySet,
    html: BodySet,
}

fn load(ldb: &str, ndb: &str) -> Rules {
    let (mut b, mut meta) = (BodyBuilders::default(), RuleTable::default());
    let mut cov = SourceCoverage::new("t", std::path::Path::new("t.ldb"), Format::Ldb);
    parse_ldb(ldb.as_bytes(), &mut cov, &mut b, &mut meta, &mut |_, _, _| true);
    assert!(cov.reconciles(), "{cov:?}");
    let mut other = SourceCoverage::new("t", std::path::Path::new("t.ndb"), Format::Ndb);
    ndb::parse_ndb(ndb.as_bytes(), &mut other, &mut b, &mut meta, &mut |_, _, _| true);
    assert_eq!(other.invalid_total() + other.unsupported_total(), 0, "{other:?}");
    Rules { cov, meta, raw: b.raw.build().unwrap(), text: b.text.build().unwrap(), html: b.html.build().unwrap() }
}

impl Rules {
    fn names(&self, ids: &[u32]) -> Vec<String> {
        let mut v: Vec<String> = ids.iter().map(|&i| self.meta.name(i).unwrap().to_string()).collect();
        v.sort();
        v
    }

    fn on(&self, data: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        self.raw.matches(data, &mut out).unwrap();
        self.names(&out)
    }
}

/// Whether one supported record matches `data`.
fn m(record: &str, data: &[u8]) -> bool {
    let r = load(record, "");
    assert_eq!(r.cov.native_supported, 1, "{record}: {:?}", r.cov);
    !r.on(data).is_empty()
}

/// A record for any file with subsignatures 0 = "ab", 1 = "cd", 2 = "ef".
fn abc(expression: &str) -> String {
    format!("T;Engine:51-255,Target:0;{expression};{};{};{}", hex(b"ab"), hex(b"cd"), hex(b"ef"))
}

// ───────────────────────────── operators ─────────────────────────────

#[test]
fn every_operator_matches_and_does_not_match() {
    let cases: &[(&str, &[&str], &[&str])] = &[
        ("0", &["ab"], &["cd", ""]),
        ("0&1", &["ab cd", "cd ab"], &["ab", "cd", "ef"]),
        ("0|1", &["ab", "cd", "ab cd"], &["ef", ""]),
        ("(0&1)|2", &["ab cd", "ef"], &["ab", "cd"]),
        ("0&(1|2)", &["ab cd", "ab ef"], &["ab", "cd ef"]),
        ("(0|1)&(1|2)", &["cd", "ab ef"], &["ab", "ef"]),
        ("((0&1)|(1&2))", &["ab cd", "cd ef"], &["ab ef", "cd"]),
        // Exactly X times.
        ("0=2", &["ab ab"], &["ab", "ab ab ab", ""]),
        ("(0)=1", &["ab"], &["ab ab", ""]),
        ("0&1=0", &["ab"], &["ab cd", "cd", ""]),
        // More and fewer than X times.
        ("0>1", &["ab ab", "ab ab ab"], &["ab", ""]),
        ("0>0", &["ab", "ab ab"], &["cd"]),
        ("1&0<2", &["cd", "cd ab"], &["cd ab ab", "ab"]),
        ("1&0<1", &["cd"], &["cd ab"]),
        // Groups: matches of any of the subsignatures count.
        ("(0|1)=3", &["ab ab ab", "ab cd ab"], &["ab cd", "ab ab cd cd"]),
        ("((0|1)|2)>2", &["ab cd ef", "ef ef ef"], &["ab cd", "ef ef"]),
        ("2&(0|1)<2", &["ef", "ef ab", "ef cd"], &["ef ab cd", "ef ab ab"]),
        ("2&(0|1)=0", &["ef"], &["ef ab", "ef cd"]),
        // ... of at least Y different ones.
        ("(0|1|2)>2,2", &["ab ab cd", "ab cd ef"], &["ab ab ab", "ab cd"]),
        ("(0|1|2)>0,3", &["ab cd ef"], &["ab cd cd", "ab"]),
        ("(0|1)=3,2", &["ab cd cd"], &["ab ab ab", "ab cd", "ab ab cd cd"]),
        ("2&(0|1|2)<4,2", &["ef ab", "ef ab ab"], &["ef", "ef ef", "ef ab ab ab"]),
        ("0>1,1", &["ab ab"], &["ab"]),
        // A comparison is one operand of the others.
        ("0>1&1", &["ab cd ab"], &["ab cd", "ab ab"]),
        ("((0|1)>1,2)&(2|0)", &["ab cd"], &["cd cd ef", "cd ef"]),
    ];
    for (e, yes, no) in cases {
        for d in *yes {
            assert!(m(&abc(e), d.as_bytes()), "{e} must match {d:?}");
        }
        for d in *no {
            assert!(!m(&abc(e), d.as_bytes()), "{e} must not match {d:?}");
        }
    }
}

#[test]
fn overlapping_occurrences_decide_nothing_that_is_not_certain() {
    // "aaa" holds "aa" twice, or once without overlap: neither count is claimed.
    let r = |e: &str| format!("T;Target:0;{e};{};{}", hex(b"aa"), hex(b"cd"));
    for (e, data, want) in [
        ("0>0", "aaa", true),
        ("0>1", "aaa", false),
        ("0=1", "aaa", false),
        ("0=2", "aaa", false),
        ("1&0<2", "aaa cd", false),
        ("1&0<3", "aaa cd", true),
        ("0>1", "aa aa", true),
        ("0>1", "aaaa", true),
        ("0=2", "aa aa", true),
        ("0=2", "aaaa", false),
    ] {
        assert_eq!(m(&r(e), data.as_bytes()), want, "{e} on {data:?}");
    }
}

#[test]
fn subsignatures_use_the_body_grammar_and_offsets() {
    let r = |sub: &str| format!("T;Target:0;0;{sub}");
    for (sub, yes, no) in [
        ("6162??63", &b"xabxc"[..], &b"xabc"[..]),
        ("61626?", b"abc", b"abC"),
        ("6162{2}6364", b"ab..cd", b"ab.cd"),
        ("6162{1-2}6364", b"ab.cd", b"ab...cd"),
        ("6162*6364", b"ab.....cd", b"cd.....ab"),
        ("6162*6364*6566", b"ab cd ef", b"ab ef cd"),
        ("2:6162", b"..ab", b".ab"),
        ("1,1:6162", b"..ab", b"...ab"),
        ("EOF-2:6162", b"..ab", b"ab.."),
        ("*:6162", b"..ab", b"..aB"),
    ] {
        assert!(m(&r(sub), yes), "{sub}");
        assert!(!m(&r(sub), no), "{sub}");
    }
    // Counts respect the offset.
    let r = format!("T;Target:0;0>1;0,3:{}", hex(b"ab"));
    assert!(m(&r, b"abab"));
    assert!(!m(&r, b"ab..ab"));
}

// ───────────────────────────── modifiers ─────────────────────────────

fn wide(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}

type Contents<'a> = &'a [&'a [u8]];

#[test]
fn every_modifier_matches_and_does_not_match() {
    let r = |hexes: &str, mods: &str| format!("T;Engine:81-255,Target:0;0;{hexes}::{mods}");
    let word = hex(b"Key7");
    let w = wide("Key7");
    let cases: &[(&str, Contents, Contents)] = &[
        ("i", &[b"Key7", b"kEY7", b"..KEY7.."], &[b"Kez7", b"Key8", &w]),
        ("a", &[b"Key7"], &[b"key7", &w]),
        ("w", &[&w], &[b"Key7", b"K\0e\0y\x007", b"k\0e\0y\x007\0"]),
        ("wa", &[b"Key7", &w], &[b"key7", b"K\0ey7"]),
        ("aw", &[b"Key7", &w], &[b"key7"]),
        ("wi", &[&w, b"K\0E\0Y\x007\0"], &[b"Key7"]),
        ("iwa", &[b"KEY7", b"k\0e\0y\x007\0"], &[b"KE\0Y7"]),
        ("f", &[b"Key7", b" Key7 ", b"(Key7)", b"_Key7\xff", b"aKey7 Key7"], &[b"aKey7", b"Key7a", b"0Key7", b"Key79", b"key7"]),
        ("fi", &[b"KEY7", b"-kEY7-"], &[b"xKEY7", b"KEY7x"]),
        ("fa", &[b"Key7"], &[b"Key7a"]),
    ];
    for (mods, yes, no) in cases {
        for d in *yes {
            assert!(m(&r(&word, mods), d), "::{mods} must match {d:?}");
        }
        for d in *no {
            assert!(!m(&r(&word, mods), d), "::{mods} must not match {d:?}");
        }
    }
    // Only letters have two cases: 0x40 / 0x60 and 0x5b / 0x7b differ in the same bit.
    assert!(!m(&r("405b41", "i"), b"\x60\x7ba"));
    assert!(m(&r("405b41", "i"), b"@[a"));
    // A wildcard stands for one byte, also in a wide subsignature.
    assert!(m(&r("4142??4344", "w"), b"A\0B\0.C\0D\0"));
    assert!(!m(&r("4142??4344", "w"), b"A\0B\0.\0C\0D\0"));
    // Every part and gap keeps its meaning.
    assert!(m(&r("4142{1-2}4344*4546", "i"), b"aB..Cd....eF"));
    assert!(!m(&r("4142{1-2}4344*4546", "i"), b"aB...Cd....eF"));
    assert!(m(&r("4142*4344", "f"), b"ABx xCD"));
    assert!(!m(&r("4142*4344", "f"), b"xAB CD"));
    assert!(!m(&r("4142*4344", "f"), b"AB CDx"));
    assert!(m(&r("4142*4344", "f"), b"AB CDx CD"), "a later end is a full word");
    // Counted: only occurrences that are full words, in either case.
    let c = format!("T;Target:0;0=2;{}::fi", hex(b"key"));
    assert!(m(&c, b"KEY key keys monkey"));
    assert!(!m(&c, b"KEY keys monkey"));
}

// ───────────────────────────── description ─────────────────────────────

#[test]
fn target_description_limits_apply() {
    let r = |d: &str| format!("T;{d};0;{}", hex(b"ab"));
    let size = r("Engine:51-255,Target:0,FileSize:4-6");
    for (n, want) in [(3, false), (4, true), (6, true), (7, false)] {
        let mut d = b"ab".to_vec();
        d.resize(n, b'.');
        assert_eq!(m(&size, &d), want, "{n} bytes");
    }
    assert!(m(&r("Target:0,Container:CL_TYPE_ANY"), b"ab"));
    assert!(m(&r("Engine:240-255,Target:0"), b"ab"));
    // A size belongs to its rule, not to the next one.
    let two = load(&format!("{size}\nU;Target:0;0;{}\n", hex(b"ab")), "");
    assert_eq!(two.on(b"ab"), ["U"]);
    assert_eq!(two.on(b"ab.."), ["T", "U"]);
}

/// Content that holds everything the subsignatures below look for, in several forms.
const BAIT: &[u8] = b"abcdef AbCdEf a\0b\0c\0d\0e\0f\0 ab cd ef ab cd ef clamav <html>ab cd</html>";

#[test]
fn an_unsupported_construct_is_counted_and_never_matches() {
    let (a, c) = (hex(b"ab"), hex(b"cd"));
    let r = |d: &str, rest: &str| format!("T;{d};{rest}");
    let sub = |s: &str| r("Target:0", &format!("0|1;{a};{s}"));
    let count = |e: &str, s: &str| r("Target:0", &format!("{e};{a};{s}"));
    let cases = [
        ("subsig_pcre", sub("0/clamav/g")),
        ("subsig_byte_compare", sub("0(>>4#hb2#>1)")),
        ("subsig_macro", sub("${1-7}12$")),
        ("subsig_fuzzy_image", sub("fuzzy_img#af2ad01ed42993c7#0")),
        ("alternation", sub("61(62|63)64")),
        ("char_class", sub("(B)616263")),
        ("negation", sub("61!(62)6364")),
        ("byte_negation", sub("6162~6364")),
        ("offset_executable", sub("EP+0:6162")),
        ("offset_executable", sub("SL+0:6162")),
        ("offset_special", sub("VI:6162")),
        ("modifier_unknown", sub("6162::z")),
        ("modifier_repeated", sub("6162::ii")),
        ("modifier_nocase_nibble", sub("61626?::i")),
        ("modifier_wide_nibble", sub("61626?::w")),
        ("modifier_wide_fullword", sub("6162::wf")),
        ("modifier_wide_fullword", sub("6162::iwfa")),
        ("max_flevel", r("Engine:51-100,Target:0", &format!("0;{a}"))),
        ("min_flevel", r("Engine:241-255,Target:0", &format!("0;{a}"))),
        ("engine_position", r("Target:0,Engine:51-255", &format!("0;{a}"))),
        ("description_repeated", r("Engine:51-255,Target:0,Target:0", &format!("0;{a}"))),
        ("description_unknown_key", r("Target:0,Colour:1", &format!("0;{a}"))),
        ("target_missing", r("Engine:51-255", &format!("0;{a}"))),
        ("target_type_1_pe", r("Target:1", &format!("0;{a}"))),
        ("target_type_10_pdf", r("Target:10", &format!("0;{a}"))),
        ("entry_point", r("Target:0,EntryPoint:0-10", &format!("0;{a}"))),
        ("number_of_sections", r("Target:0,NumberOfSections:1-2", &format!("0;{a}"))),
        ("icon_group", r("Target:0,IconGroup1:X", &format!("0;{a}"))),
        ("icon_group", r("Target:0,IconGroup2:X", &format!("0;{a}"))),
        ("container_type", r("Target:0,Container:CL_TYPE_ZIP", &format!("0;{a}"))),
        ("container_intermediates", r("Target:0,Intermediates:CL_TYPE_ZIP>CL_TYPE_ANY", &format!("0;{a}"))),
        ("handler_type", r("Target:0,HandlerType:CL_TYPE_PDF", &format!("0;{a}"))),
        ("file_size_normalized", r("Target:7,FileSize:1-9", &format!("0;{a}"))),
        ("normalized_offset", r("Target:7", &format!("0;0:{a}"))),
        ("normalized_unmatchable", r("Target:7", "0;4142")),
        ("normalized_unmatchable", r("Target:7", &format!("0;{a}::w"))),
        ("normalized_script", r("Target:3", &format!("0;{}::i", hex(b"N001=1")))),
        ("expression_mixed_operators", r("Target:0", &format!("0&1|2;{a};{c};{a}"))),
        ("expression_without_match", count("0=0", &c)),
        ("expression_without_match", count("0<3", &c)),
        ("expression_without_match", count("0|1=0", &c)),
        ("count_and_block", count("(0&1)>1", &c)),
        ("count_and_block", count("0|((0&1)=0)", &c)),
        ("count_nested", count("(0|(1>1))>1", &c)),
        ("count_repeated", count("(0|0)>1", &c)),
        ("count_repeated", count("(0|1)>1", &a)),
        ("count_distinct", count("0>1,2", &c)),
        ("count_impossible", count("(0|1)>1,3", &c)),
        ("count_impossible", count("(0|1)=1,2", &c)),
        ("count_impossible", count("0|(0|1)<2,2", &c)),
        ("count_variable_length", count("1>1", "6162{1-2}6364")),
        ("count_variable_length", count("1>1", "6162*6364")),
        ("count_wide_ascii", count("1>1", "6162::wa")),
        ("count_html", r("Target:3", &format!("0=2;{a}"))),
        ("count_html", r("Target:3", &format!("0&1=0;{a};{c}"))),
    ];
    for (reason, record) in &cases {
        let l = load(record, "");
        assert_eq!(l.cov.unsupported, BTreeMap::from([(reason.to_string(), 1)]), "{record}");
        assert_eq!((l.cov.native_supported, l.meta.len()), (0, 0), "{record}");
        assert_eq!(l.raw.sig_count() + l.text.sig_count() + l.html.sig_count(), 0, "no part of {record} is loaded");
    }
    // All together with one rule that runs: only that one matches.
    let all: String = cases.iter().map(|(_, r)| format!("{r}\n")).collect();
    let l = load(&format!("{all}Good;Target:0;0;{a}\n"), "");
    assert_eq!((l.cov.native_supported, l.cov.unsupported_total()), (1, cases.len() as u64));
    assert_eq!(l.on(BAIT), ["Good"]);
    // The same constructs without the unsupported part do match this content.
    assert!(m(&sub("6162::i"), BAIT));
    assert!(m(&count("(0|1)>1,2", &c), BAIT));
}

#[test]
fn a_malformed_record_is_invalid() {
    let a = hex(b"ab");
    let deep = |n: usize| format!("{}0{}", "(".repeat(n), ")".repeat(n));
    let long = vec!["0"; MAX_EXPRESSION / 2 + 1].join("|");
    let subs = |n: usize| vec![a.as_str(); n].join(";");
    let e = |e: &str| format!("T;Target:0;{e};{a}");
    let cases = [
        ("field_count", "T".to_string()),
        ("field_count", "T;Target:0;0".to_string()),
        ("empty_name", format!(";Target:0;0;{a}")),
        ("empty_signature", format!("T;Target:0;0;{a};")),
        ("subsig_count", format!("T;Target:0;0;{}", subs(65))),
        ("subsig_index", e("1")),
        ("subsig_index", e("0|999999999")),
        ("expression", e("")),
        ("expression", e("0&")),
        ("expression", e("&0")),
        ("expression", e("(0")),
        ("expression", e("0)")),
        ("expression", e("()")),
        ("expression", e("0 & 0")),
        ("expression", e("0=")),
        ("expression", e("0>1,")),
        ("expression", e("0>1>1")),
        ("expression", e("0==1")),
        ("expression", e("0=-1")),
        ("expression", e("0=1234567890")),
        ("expression", e("!0")),
        ("description", format!("T;Target;0;{a}")),
        ("description", format!("T;;0;{a}")),
        ("target_type", format!("T;Target:x;0;{a}")),
        ("target_type", format!("T;Target:13;0;{a}")),
        ("target_type", format!("T;Target:+1;0;{a}")),
        ("engine_range", format!("T;Engine:51,Target:0;0;{a}")),
        ("engine_range", format!("T;Engine:90-80,Target:0;0;{a}")),
        ("file_size", format!("T;Target:0,FileSize:9-1;0;{a}")),
        ("file_size", format!("T;Target:0,FileSize:1-99999999999999999999999;0;{a}")),
        ("modifier", format!("T;Target:0;0;{a}::")),
        ("hex", "T;Target:0;0;6162zz".to_string()),
        ("no_static_2", "T;Target:0;0;61??62".to_string()),
        ("no_static_2", "T;Target:0;0;61::w".to_string()),
        ("offset", format!("T;Target:0;0;x:{a}")),
        // Malformed wins over unsupported, wherever it is.
        ("hex", "T;Target:1,HandlerType:X;0;6162zz".to_string()),
        ("expression", format!("T;Target:0;0&1|;{a};0/x/")),
    ];
    for (reason, record) in &cases {
        let l = load(record, "");
        assert_eq!(l.cov.invalid, BTreeMap::from([(reason.to_string(), 1)]), "{record}");
        assert_eq!((l.cov.native_supported, l.raw.sig_count()), (0, 0), "{record}");
    }
    // Sizes: the largest accepted, and one more.
    assert!(m(&format!("T;Target:0;63;{}", subs(64)), b"ab"));
    assert!(m(&e(&deep(MAX_DEPTH)), b"ab"));
    for (reason, x) in [("expression_too_deep", deep(MAX_DEPTH + 1)), ("expression_too_deep", deep(2000)), ("expression_too_long", long)] {
        assert_eq!(load(&e(&x), "").cov.unsupported, BTreeMap::from([(reason.to_string(), 1)]));
    }
    // Lines that are not records, not UTF-8, or empty.
    let mut b = BodyBuilders::default();
    let mut cov = SourceCoverage::new("t", std::path::Path::new("t.ldb"), Format::Ldb);
    parse_ldb(b"# c\n\n  \n\xff;Target:0;0;6162\n", &mut cov, &mut b, &mut RuleTable::default(), &mut |_, _, _| true);
    assert_eq!((cov.non_rule_lines, cov.invalid["not_utf8"]), (3, 1));
    assert!(cov.reconciles());
}

#[test]
fn a_body_rule_and_a_subsignature_share_data_and_keep_their_own_results() {
    let (a, c) = (hex(b"abcd"), hex(b"wxyz"));
    let l = load(&format!("L.Both;Target:0;0&1;{a};{c}\nL.Twice;Target:0;0=2;{a}\n"), &format!("N.One:0:*:{a}\nN.Two:0:*:{a}\n"));
    assert_eq!(l.raw.sig_count(), 2);
    assert_eq!(l.on(b"abcd"), ["N.One", "N.Two"]);
    assert_eq!(l.on(b"abcd abcd"), ["L.Twice", "N.One", "N.Two"]);
    assert_eq!(l.on(b"abcd wxyz"), ["L.Both", "N.One", "N.Two"]);
    assert_eq!(l.on(b"wxyz"), Vec::<String>::new());
    // The worker's state does not carry over from one file to the next.
    let mut sc = MatchScratch::default();
    for (data, want) in [(&b"abcd abcd"[..], 3), (b"abcd", 2), (b"", 0), (b"abcd", 2), (b"abcd wxyz abcd", 4)] {
        let mut out = Vec::new();
        l.raw.matches_with(data, &mut out, &mut sc).unwrap();
        assert_eq!(out.len(), want, "{data:?}");
    }
}

// ───────────────────────────── limits ─────────────────────────────

/// Work counters of one run (no clock).
fn work(l: &Rules, data: &[u8]) -> (bool, u64, u64, Vec<String>) {
    let (mut sc, mut out) = (MatchScratch::default(), Vec::new());
    let ok = l.raw.matches_with(data, &mut out, &mut sc).is_ok();
    (ok, sc.stats().verified, sc.stats().eval_steps, l.names(&out))
}

#[test]
fn work_is_bounded_by_counters() {
    // Counting stops as soon as the answer is known, however often the content occurs.
    let l = load(&format!("T;Target:0;0>9;{}", hex(b"ab")), "");
    let few = work(&l, &b"ab".repeat(1_000));
    let many = work(&l, &b"ab".repeat(100_000));
    assert_eq!((few.0, few.1, few.2), (true, 10, many.2), "ten occurrences are examined");
    assert_eq!((many.0, many.1, many.3), (true, 10, vec!["T".to_string()]));

    // A count that is never reached costs one step per occurrence: linear.
    let l = load(&format!("T;Target:0;0>999999999;{}", hex(b"ab")), "");
    for n in [1_000, 2_000, 4_000] {
        let w = work(&l, &b"ab".repeat(n));
        assert_eq!((w.0, w.1), (true, n as u64));
    }

    // The most expensive expressions: each step is charged, once per rule and content.
    let steps = |rules: usize| {
        let l = load(&costly(rules), "");
        assert_eq!(l.cov.native_supported, rules as u64, "{:?}", l.cov);
        let w = work(&l, b"ab cd");
        assert!(w.0 && w.3.is_empty());
        assert_eq!(work(&l, b"cd.....ab").2, w.2, "independent of the size of the content");
        w.2
    };
    assert_eq!(steps(1), COSTLY);
    assert_eq!(steps(10), 10 * COSTLY);
}

/// Rules with a long expression that is false for "ab cd", and the steps each of them takes.
fn costly(rules: usize) -> String {
    let expr = ["(0|1)>9"; 450].join("|");
    (0..rules).map(|i| format!("T{i};Target:0;{expr};6162;6364\n")).collect()
}
const COSTLY: u64 = 450 + 449 + 2 * 451;

#[test]
fn an_exhausted_budget_is_reported_and_never_makes_a_rule_match() {
    // Expressions: more rules than the budget allows.
    let l = load(&costly((EVAL_BUDGET / COSTLY) as usize + 9), "");
    let w = work(&l, b"ab cd");
    assert!(!w.0, "reported");
    assert!(w.2 > EVAL_BUDGET && w.2 <= EVAL_BUDGET + COSTLY, "stopped at the budget: {}", w.2);

    // Search: "ab" exhausts the hits; "cd" stands behind them and is not reached.
    let l = load(
        &format!("Absent;Target:0;0&1=0;{0};{1}\nFew;Target:0;0&1<5;{0};{1}\nSeen;Target:0;0>3;{0};{1}\n", hex(b"zz"), hex(b"ab")),
        "",
    );
    assert_eq!(l.on(b"zz"), ["Absent", "Few"]);
    let mut noise = String::from("Absent;Target:0;0&1=0;7a7a;6364\nPresent;Target:0;0;7a7a\n");
    for i in 0..10 {
        noise.push_str(&format!("N{i};Target:0;0;{}:6162\n", 2 * i + 1));
    }
    let l = load(&noise, "");
    let mut data = b"zz".to_vec();
    data.extend(b"ab".repeat(HIT_BUDGET / 10 + 1));
    data.extend_from_slice(b"cd");
    let w = work(&l, &data);
    assert!(!w.0, "reported");
    assert_eq!(w.3, ["Present"], "what was found counts; what was not searched is not absent");
    assert!(w.1 <= WORK_BUDGET);
}

// ───────────────────────── comparison with a direct evaluation ─────────────────────────

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[derive(Clone, Debug)]
enum Tok {
    Byte(u8),
    Skip(usize, usize),
}

#[derive(Clone, Debug)]
struct Sub {
    toks: Vec<Tok>,
    nocase: bool,
    wide: bool,
    ascii: bool,
    word: bool,
}

const FAR: usize = usize::MAX;

impl Sub {
    fn random(r: &mut Rng) -> Sub {
        let mut toks = Vec::new();
        for part in 0..1 + r.below(2) {
            if part > 0 {
                toks.push([Tok::Skip(1, 1), Tok::Skip(2, 2), Tok::Skip(1, 2), Tok::Skip(0, FAR)][r.below(4)].clone());
            }
            toks.extend((0..2 + r.below(2)).map(|_| Tok::Byte(b"aAb."[r.below(4)])));
        }
        let wide = r.below(4) == 0;
        Sub { toks, nocase: r.below(3) == 0, wide, ascii: wide && r.below(2) == 0, word: !wide && r.below(4) == 0 }
    }

    fn text(&self) -> String {
        let mut s = String::new();
        for t in &self.toks {
            s += &match t {
                Tok::Byte(b) => format!("{b:02x}"),
                Tok::Skip(0, FAR) => "*".into(),
                Tok::Skip(a, b) if a == b => "??".repeat(*a),
                Tok::Skip(a, b) => format!("{{{a}-{b}}}"),
            };
        }
        let flags = [(self.nocase, 'i'), (self.wide, 'w'), (self.ascii, 'a'), (self.word, 'f')];
        let mods: String = flags.iter().filter(|f| f.0).map(|f| f.1).collect();
        if mods.is_empty() { s } else { format!("{s}::{mods}") }
    }

    /// Every (start, end) at which it matches.
    fn occurrences(&self, d: &[u8]) -> BTreeSet<(usize, usize)> {
        let mut all = BTreeSet::new();
        for wide in [false, true] {
            if if wide { !self.wide } else { self.wide && !self.ascii } {
                continue;
            }
            for start in 0..d.len() {
                let mut at = BTreeSet::from([start]);
                for t in &self.toks {
                    at = at
                        .into_iter()
                        .flat_map(|p| match *t {
                            Tok::Byte(b) => {
                                let same = d.get(p).is_some_and(|&x| x == b || self.nocase && x.eq_ignore_ascii_case(&b));
                                let nul = !wide || d.get(p + 1) == Some(&0);
                                if same && nul { vec![p + 1 + usize::from(wide)] } else { vec![] }
                            }
                            Tok::Skip(a, b) => (p + a..=p.saturating_add(b).min(d.len())).collect(),
                        })
                        .collect();
                }
                let word = |i: usize| d.get(i).is_some_and(u8::is_ascii_alphanumeric);
                all.extend(at.into_iter().filter(|&e| !self.word || !(start > 0 && word(start - 1) || word(e))).map(|e| (start, e)));
            }
        }
        all
    }
}

enum Tree {
    Leaf(usize),
    Join(char, Vec<Tree>),
    Count(Vec<usize>, char, u64, u64),
}

impl Tree {
    fn random(r: &mut Rng, n: usize, depth: usize) -> Tree {
        match r.below(if depth == 0 { 2 } else { 4 }) {
            0 => Tree::Leaf(r.below(n)),
            1 => {
                let from = r.below(n);
                let set: Vec<usize> = (from..n.min(from + 1 + r.below(3))).collect();
                Tree::Count(set, ['=', '>', '<'][r.below(3)], r.below(4) as u64, r.below(3) as u64)
            }
            k => Tree::Join(['&', '|'][k - 2], (0..2 + r.below(2)).map(|_| Tree::random(r, n, depth - 1)).collect()),
        }
    }

    fn text(&self) -> String {
        match self {
            Tree::Leaf(i) => i.to_string(),
            Tree::Join(c, v) => format!("({})", v.iter().map(Tree::text).collect::<Vec<_>>().join(&c.to_string())),
            Tree::Count(set, c, n, y) => {
                let s = set.iter().map(usize::to_string).collect::<Vec<_>>().join("|");
                let y = if *y > 0 { format!(",{y}") } else { String::new() };
                format!("({s}){c}{n}{y}")
            }
        }
    }

    /// `counts`: per subsignature its occurrences without overlap, and all.
    fn holds(&self, counts: &[(u64, u64)]) -> bool {
        match self {
            Tree::Leaf(i) => counts[*i].1 > 0,
            Tree::Join('&', v) => v.iter().all(|t| t.holds(counts)),
            Tree::Join(_, v) => v.iter().any(|t| t.holds(counts)),
            Tree::Count(set, c, n, y) => {
                let ok = |x: u64| match c {
                    '=' => x == *n,
                    '>' => x > *n,
                    _ => x < *n,
                };
                set.iter().filter(|&&i| counts[i].1 > 0).count() as u64 >= *y
                    && ok(set.iter().map(|&i| counts[i].0).sum())
                    && ok(set.iter().map(|&i| counts[i].1).sum())
            }
        }
    }
}

#[test]
fn random_rules_match_as_a_direct_evaluation_does() {
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    let (mut run, mut matched, mut refused) = (0u32, 0u32, 0u32);
    for _ in 0..3_000 {
        let rules: Vec<(Vec<Sub>, Tree)> = (0..1 + r.below(5))
            .map(|_| {
                let subs: Vec<Sub> = (0..1 + r.below(4)).map(|_| Sub::random(&mut r)).collect();
                let tree = Tree::random(&mut r, subs.len(), 2);
                (subs, tree)
            })
            .collect();
        let line = |i: usize| {
            let (subs, tree) = &rules[i];
            format!("R{i};Target:0;{};{}\n", tree.text(), subs.iter().map(Sub::text).collect::<Vec<_>>().join(";"))
        };
        let runs: Vec<bool> = (0..rules.len())
            .map(|i| {
                let c = load(&line(i), "").cov;
                assert_eq!(c.invalid_total(), 0, "{}: {c:?}", line(i));
                c.native_supported == 1
            })
            .collect();
        let l = load(&(0..rules.len()).map(line).collect::<String>(), "");
        for _ in 0..4 {
            let data: Vec<u8> = (0..r.below(30)).map(|_| b"aAab.\0\0"[r.below(7)]).collect();
            let mut want = Vec::new();
            for (i, (subs, tree)) in rules.iter().enumerate() {
                if !runs[i] {
                    refused += 1;
                    continue;
                }
                let counts: Vec<(u64, u64)> = subs
                    .iter()
                    .map(|s| {
                        let o = s.occurrences(&data);
                        let (mut apart, mut end) = (0, 0);
                        for &(s, e) in &o {
                            if s >= end {
                                apart += 1;
                                end = e;
                            }
                        }
                        (apart, o.len() as u64)
                    })
                    .collect();
                run += 1;
                if tree.holds(&counts) {
                    want.push(format!("R{i}"));
                }
            }
            matched += want.len() as u32;
            assert_eq!(l.on(&data), want, "{data:?}\n{}", (0..rules.len()).map(line).collect::<String>());
        }
    }
    assert!(run > 5_000 && matched > 1_000 && refused > 1_000, "{run} evaluated, {matched} matched, {refused} not run");
}

// ───────────────────────────── the program ─────────────────────────────

struct Root(PrivateDir);
impl Root {
    fn new(tag: &str) -> Self {
        Root(PrivateDir::new(tag))
    }
    fn s(&self, rel: &str) -> String {
        self.0.join(rel).to_str().unwrap().to_string()
    }
    fn w(&self, rel: &str, d: &[u8]) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, d).unwrap();
    }
    fn raw(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_imvscan"))
            .env("IMVSCAN_TEST", "1")
            .env("IMVSCAN_TEST_CLOCK_AHEAD", "3600")
            .env_remove("IMVSCAN_FAULT")
            .arg("--root")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let (c, o, e) = self.raw(args);
        (c, serde_json::from_str(&o).unwrap_or_else(|x| panic!("{x}: {o} {e}")))
    }
    /// Development-mode scan of `tree` with the rules in `rules`.
    fn scan(&self) -> (i32, Value) {
        let (rules, tree) = (self.s("rules"), self.s("tree"));
        self.json(&["scan", "--all", "--format", "json", "--rules", &rules, &tree])
    }
}

fn file<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with(name)).unwrap_or_else(|| panic!("{name}: {v:#}"))
}

/// "rule" or "rule@view" of every finding of a file, sorted.
fn found(v: &Value, name: &str) -> Vec<String> {
    let findings = file(v, name)["findings"].as_array().cloned().unwrap_or_default();
    let mut r: Vec<String> = findings
        .iter()
        .map(|f| {
            assert_eq!(f["engine"], "pattern");
            let view = f["content_view"].as_str().map(|v| format!("@{v}")).unwrap_or_default();
            format!("{}{view}", f["rule_name"].as_str().unwrap())
        })
        .collect();
    r.sort();
    r
}

#[test]
fn a_scan_runs_the_rules_on_the_content_of_their_target_and_counts_them() {
    let r = Root::new("scan");
    let two = |t: u32, a: &str, b: &str| format!("Engine:51-255,Target:{t};0&1;{};{}", hex(a.as_bytes()), hex(b.as_bytes()));
    let rules = [
        format!("Raw;{}", two(0, "Marker\tOne", "Marker Two")),
        format!("Text;{}", two(7, "marker one", "marker two")),
        format!("Html;{}", two(3, "<p>marker one", "marker two")),
        format!("TextOnce;Target:7;0&1=1;{};{}", hex(b"marker one"), hex(b"marker two")),
        format!("Excluded;{}", two(0, "Marker\tOne", "Marker Two")),
        format!("Pcre;Target:0;1;{};0/Marker/", hex(b"Marker")),
        "Broken;Target:0;0".to_string(),
    ];
    r.w("rules/a.ldb", (rules.join("\n") + "\n").as_bytes());
    r.w("rules/a.ign2", b"Excluded\n");
    r.w("tree/page.html", b"<html><P>Marker\tOne</P> Marker Two</html>");
    r.w("tree/lower.txt", b"marker one marker two marker two");
    r.w("tree/half.txt", b"Marker\tOne");
    let mut binary = b"\x7fELF\0\0\0\0\0\0\0\0".repeat(20);
    binary.extend_from_slice(b"Marker\tOne Marker Two marker one marker two");
    r.w("tree/binary", &binary);
    let (c, v) = r.scan();
    assert_eq!(c, 1, "{v:#}");
    let view = |n: &str, k: &str| format!("{n}@normalized_{k}");
    assert_eq!(found(&v, "page.html"), [view("Html", "html"), "Raw".into(), view("Text", "text"), view("TextOnce", "text")]);
    assert_eq!(found(&v, "lower.txt"), [view("Text", "text")]);
    assert_eq!(found(&v, "half.txt"), Vec::<String>::new());
    assert_eq!(found(&v, "binary"), ["Raw"], "no text or HTML rule runs on raw bytes");
    let rc = &v["rule_coverage"];
    assert_eq!((&rc["rules_received"], &rc["rules_active"]), (&7.into(), &4.into()), "{rc:#}");
    assert_eq!((&rc["rules_unsupported"], &rc["rules_invalid"]), (&1.into(), &1.into()), "{rc:#}");
    assert_eq!(rc["formats_partially_executed"], serde_json::json!(["ldb"]), "{rc:#}");
    assert_eq!(v["rules"]["pattern_rules"], 4, "{:#}", v["rules"]);
    assert_eq!(v["rules"]["reconciled"], true);
    let f = &file(&v, "binary")["findings"][0];
    assert_eq!((&f["rule_id"], &f["source"], &f["provider"]), (&"a.ldb:1:Raw".into(), &"a.ldb".into(), &"local".into()));

    // The exclusion list decides: without it the rule runs.
    fs::remove_file(r.s("rules/a.ign2")).unwrap();
    assert_eq!(found(&r.scan().1, "binary"), ["Excluded", "Raw"]);
}

#[test]
fn a_file_over_the_search_limit_is_incomplete_and_absence_is_not_claimed() {
    let r = Root::new("limit");
    let mut rules = String::from("Absent;Target:0;0&1=0;7a7a7a;636465\n");
    for i in 0..60 {
        rules.push_str(&format!("N{i};Target:0;0;{}:6162\n", 2 * i + 1));
    }
    r.w("rules/a.ldb", rules.as_bytes());
    let mut data = b"zzz.".to_vec();
    r.w("tree/small", &data);
    data.extend(b"ab".repeat(HIT_BUDGET / 60 + 1));
    data.extend_from_slice(b"cde");
    r.w("tree/dense", &data);
    let (_, v) = r.scan();
    assert_eq!(found(&v, "small"), ["Absent"], "{v:#}");
    let f = file(&v, "dense");
    assert_eq!(f["coverage"], "PARTIAL", "{f:#}");
    assert!(f.to_string().contains("match_budget"), "{f:#}");
    assert_eq!(found(&v, "dense"), Vec::<String>::new());
}

const GEN: &str = "var/lib/imvscan/signatures/generations/000001/manifest.json";

#[test]
fn generations_and_results_of_an_older_binary_are_not_trusted_for_logical_rules() {
    use std::os::unix::fs::PermissionsExt;
    let r = Root::new("upgrade");
    r.w("etc/imvscan/rules.d/a.ldb", format!("L;Target:0;0&1;{};{}\n", hex(b"one"), hex(b"two")).as_bytes());
    r.w("etc/imvscan/rules.d/a.ndb", format!("N:0:*:{}\n", hex(b"unrelated")).as_bytes());
    r.w("tree/a.txt", b"two one");
    let (c, o, e) = r.raw(&["signatures", "compile"]);
    assert_eq!(c, 0, "{o} {e}");
    let scan = || r.json(&["scan", "--all", "--format", "json", &r.s("tree")]).1;
    assert_eq!(found(&scan(), "a.txt"), ["L"]);
    assert_eq!(file(&scan(), "a.txt")["cache"], "hit");

    // What the version before stored for this file: complete, nothing found.
    let m: imvscan::generation::GenManifest = serde_json::from_slice(&fs::read(r.s(GEN)).unwrap()).unwrap();
    let store = |running: &str| {
        let fp = imvscan::generation::fingerprints_for(&m, 8 * 1024 * 1024, running);
        let db = rusqlite::Connection::open(r.s("var/lib/imvscan/db/state.sqlite")).unwrap();
        let sql = "UPDATE cache SET hash_fp = ?1, body_fp = ?2, yara_fp = ?3, findings = '[]'";
        assert_eq!(db.execute(sql, [fp.hash, fp.body, fp.yara]).unwrap(), 1);
    };
    store(&format!("{}+rs5", env!("CARGO_PKG_VERSION")));
    let v = scan();
    assert!(file(&v, "a.txt").get("cache").is_none(), "scanned again: {v:#}");
    assert_eq!(found(&v, "a.txt"), ["L"]);
    // A change of the logical rules alone changes the identity of stored results.
    let fp = |m: &imvscan::generation::GenManifest| imvscan::generation::fingerprints_for(m, 1024, "x").body;
    let mut other = m.clone();
    other.sources.iter_mut().find(|s| s.format == "ldb").unwrap().sha256 = "0".repeat(64);
    assert_ne!(fp(&m), fp(&other));

    // A generation compiled by it says that a scan does not need this file.
    let path = r.s(GEN);
    let mut m: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(m["scan_load"]["not_executable"], serde_json::json!([]), "{m:#}");
    m["scan_load"] = serde_json::json!({ "version": 1, "not_executable": ["sources/local/a.ldb"] });
    fs::set_permissions(PathBuf::from(&path).parent().unwrap(), fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    fs::write(&path, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
    r.w("tree/b.txt", b"one two");
    assert_eq!(found(&scan(), "b.txt"), ["L"], "loaded in full");
}

/// Memory of a large generated rule set: an estimate for this shape of rules, not a benchmark.
/// Run with `--ignored --nocapture` in a release build.
#[test]
#[ignore = "prints a memory estimate; run it alone"]
fn memory_estimate() {
    fn rss_kib() -> u64 {
        let s = fs::read_to_string("/proc/self/status").unwrap();
        s.lines().find_map(|l| l.strip_prefix("VmRSS:")).unwrap().trim().trim_end_matches(" kB").parse().unwrap()
    }
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    for n in [10_000usize, 100_000] {
        let mut text = String::new();
        for i in 0..n {
            let subs: Vec<String> = (0..4)
                .map(|k| {
                    let b: Vec<u8> = (0..12 + r.below(20)).map(|_| r.below(256) as u8).collect();
                    let mods = ["", "", "", "::i", "::wa"][if k == 3 { r.below(5) } else { 0 }];
                    format!("{}{mods}", hex(&b))
                })
                .collect();
            let e = ["0&1&2&3", "(0|1)&(2|3)", "(0|1|2)>1,2&3", "0&1&2>2&3"][r.below(4)];
            text.push_str(&format!("Synthetic.Logical.Rule-{i};Engine:81-255,Target:0;{e};{}\n", subs.join(";")));
        }
        let before = rss_kib();
        let l = load(&text, "");
        assert_eq!(l.cov.native_supported, n as u64);
        let kib = rss_kib().saturating_sub(before);
        println!(
            "{n} rules, {} signatures, {} KiB of text: {kib} KiB resident, {} bytes per rule",
            l.raw.sig_count(),
            text.len() / 1024,
            kib * 1024 / n as u64
        );
    }
}
