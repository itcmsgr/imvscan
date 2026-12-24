// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Deterministic seeded mutation fuzzing of signature parsers and the body matcher
// Implements: AC-10, SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — fuzz harness and seed corpus
// =============================================================================
//! Fuzz smoke test for signature parsers and the body matcher (AC-10, SEC-009).
//!
//! Deterministic mutation fuzzing on stable Rust (no nightly / cargo-fuzz):
//! a seeded xorshift RNG mutates a seed corpus of valid and edge-case lines
//! and feeds them to every parser; parsed body signatures are run against
//! random buffers. Properties: no panic, accounting always reconciles, and the
//! matcher stays within its work budget (returns Ok or Unfinished).
//!
//! Iterations: `IMVSCAN_FUZZ_ITERS` (default 20 000 — CI smoke). Seed:
//! `IMVSCAN_FUZZ_SEED` (default 20261205). This demonstrates the absence of
//! crashes in the executed runs only; it does not prove the absence of defects.

use std::path::Path;

use imvscan::signatures::body::{BodyBuilder, BodyBuilders, Offset, parse_content, parse_offset};
use imvscan::signatures::hashdb::{self, Family, HashBuilder};
use imvscan::signatures::{Format, SourceCoverage, logical, ndb, normalize};

#[path = "support/generation.rs"]
mod generation;
#[path = "support/private_dir.rs"]
mod private_dir;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const SEEDS: &[&str] = &[
    "d41d8cd98f00b204e9800998ecf8427e:68:Seed.Md5",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709:20:Seed.Sha1:51",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855:*:Seed.Any:73:255",
    "Seed.Ndb:0:*:4142434445464748",
    "Seed.Wild:0:*:41424344??4546{2-4}4748*494a4b4c",
    "Seed.Brk:0:EOF-16,4:41[1-4]4243444546",
    "Seed.Nib:*:100,20:4a?b4c?d4e4f{-3}5051",
    "Seed.Alt:0:*:4142(43|44)4546",
    "Seed.Exec:1:EP+0:4142434445",
    "6576616c28:{HEX}php.seed.1",
    "3c3f706870{0-8}6576616c*626173653634:{HEX}php.seed.2",
    "# comment",
    "",
    "a:b:c:d:e:f:g:h",
];

const TOKENS: &[&[u8]] = &[
    b"*",
    b"{",
    b"}",
    b"[",
    b"]",
    b"(",
    b")",
    b"|",
    b"!",
    b"~",
    b"?",
    b"??",
    b":",
    b"-",
    b",",
    b"EOF-",
    b"{-",
    b"{9999999999}",
    b"{0}",
    b"\r",
    b"\xff",
    b"00",
    b"ff",
    b"\n",
];

fn mutate(r: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..1 + r.below(4) {
        match r.below(6) {
            0 if !v.is_empty() => {
                let i = r.below(v.len());
                v[i] ^= 1 << r.below(8);
            }
            1 => {
                let i = r.below(v.len() + 1);
                let t = TOKENS[r.below(TOKENS.len())];
                v.splice(i..i, t.iter().copied());
            }
            2 if !v.is_empty() => {
                let i = r.below(v.len());
                let n = r.below(v.len() - i + 1);
                v.drain(i..i + n);
            }
            3 if !v.is_empty() => {
                let i = r.below(v.len());
                let n = r.below(16).min(v.len() - i);
                let chunk = v[i..i + n].to_vec();
                let j = r.below(v.len() + 1);
                v.splice(j..j, chunk);
            }
            4 => {
                let other = SEEDS[r.below(SEEDS.len())].as_bytes();
                let cut = r.below(other.len() + 1);
                let i = r.below(v.len() + 1);
                v.splice(i..i, other[..cut].iter().copied());
            }
            _ => {
                let i = r.below(v.len() + 1);
                v.insert(i, b"0123456789abcdefABCDEF"[r.below(22)]);
            }
        }
    }
    v
}

/// Decode every hex digit pair in `s`, skipping wildcards/operators (approximates the static bytes).
fn decode_hex_runs(s: &[u8]) -> Vec<u8> {
    let hv = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < s.len() {
        match (hv(s[i]), hv(s[i + 1])) {
            (Some(a), Some(b)) => {
                out.push(a << 4 | b);
                i += 2;
            }
            _ => i += 1,
        }
    }
    out
}

fn cov(fmt: Format) -> SourceCoverage {
    SourceCoverage::new("fuzz", Path::new("fuzz.input"), fmt)
}

#[test]
fn fuzz_parsers_and_matcher() {
    let iters: u64 = std::env::var("IMVSCAN_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let seed: u64 = std::env::var("IMVSCAN_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_205);
    let mut r = Rng(seed | 1);
    let mut keep = |_: usize, _: &[u8], _: &str| true;
    let (mut parsed_body, mut matched) = (0u64, 0u64);
    for _ in 0..iters {
        // A small multi-line file of mutated records.
        let mut file = Vec::new();
        for _ in 0..1 + r.below(6) {
            let base = SEEDS[r.below(SEEDS.len())].as_bytes();
            file.extend(mutate(&mut r, base));
            file.push(b'\n');
        }
        let mut meta = imvscan::signatures::RuleTable::default();
        for (fmt, fam) in [
            (Format::Hdb, Family::ClamAv),
            (Format::Hsb, Family::ClamAv),
            (Format::LmdMd5, Family::Md5),
            (Format::LmdSha256, Family::Sha256),
        ] {
            let mut c = cov(fmt);
            hashdb::parse(&file, fam, &mut c, &mut HashBuilder::default(), &mut meta, &mut keep);
            assert!(c.reconciles(), "hash accounting must reconcile: {c:?}");
        }
        let mut bb = BodyBuilders::default();
        let mut c = cov(Format::Ndb);
        ndb::parse_ndb(&file, &mut c, &mut bb, &mut meta, &mut keep);
        assert!(c.reconciles(), "ndb accounting must reconcile: {c:?}");
        let mut c = cov(Format::LmdHex);
        ndb::parse_lmd_hex(&file, &mut c, &mut bb.raw, &mut meta, &mut keep);
        assert!(c.reconciles(), "lmd hex accounting must reconcile: {c:?}");

        // Direct grammar fuzzing + matching on random / adversarial buffers.
        let seed_line = SEEDS[3 + r.below(5)];
        let base = seed_line.rsplit(':').next().unwrap().as_bytes();
        let content = mutate(&mut r, base);
        let off = parse_offset(["*", "0", "5,3", "EOF-4", "EOF-0,9"][r.below(5)]).unwrap_or(Offset::Any);
        if let Ok(sig) = parse_content(&content, off) {
            parsed_body += 1;
            let mut b = BodyBuilder::default();
            b.add(sig, 0);
            let set = b.build().unwrap();
            let len = r.below(4096);
            let buf: Vec<u8> = if r.below(2) == 0 {
                (0..len).map(|_| r.next() as u8).collect()
            } else {
                // Repetitive data built from the signature's own decoded bytes (worst case for verification).
                let bytes = decode_hex_runs(&content);
                if bytes.is_empty() { Vec::new() } else { bytes.iter().cycle().take(len.max(bytes.len() * 3)).copied().collect() }
            };
            let mut out = Vec::new();
            if set.matches(&buf, &mut out).is_ok() && !out.is_empty() {
                matched += 1;
            }
        }
    }
    eprintln!("fuzz smoke: seed {seed}, {iters} iterations, {parsed_body} body signatures parsed, {matched} matched");
    assert!(parsed_body > 0, "the fuzzer must reach the matcher");
    assert!(matched > 0, "the fuzzer must exercise the verification path (some matches expected)");
}

const LOGICAL_SEEDS: &[&str] = &[
    "Seed.And;Engine:51-255,Target:0;0&1&2;61626364;2:6364;EOF-9:6566",
    "Seed.Count;Target:0;((0|1|2)>2,2)&(3|1);6162;6364::i;6566::f;6162??64",
    "Seed.Absent;Target:0,FileSize:2-4000;(0|1)&(2=0);6162::wa;61{1-3}6263;6162*6364*6566",
    "Seed.Text;Target:7,Container:CL_TYPE_ANY;0=2&1<3;6162;6364",
    "Seed.Html;Engine:81-255,Target:3;(0>1)|(1&2);3c623e;6162::i;6364",
    "Seed.Pcre;Engine:81-255,Target:0;0&1;6162;0/ab/i",
    "Seed.Other;Target:1,HandlerType:CL_TYPE_PDF;0;EP+0:6162",
];

const LOGICAL_TOKENS: &[&[u8]] = &[
    b";", b"::", b"i", b"w", b"a", b"f", b"&", b"|", b"(", b")", b"=0", b"=1", b">1", b"<2", b">0,2", b",", b"0", b"1", b"6162", b"*",
    b"$", b"#", b"/", b"\xff",
];

/// Arbitrary `.ldb` lines: every line is accounted for, and a rule gives the same result
/// alone as together with the others.
#[test]
fn fuzz_logical_rules() {
    let iters: u64 = std::env::var("IMVSCAN_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let seed: u64 = std::env::var("IMVSCAN_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_205);
    let mut r = Rng(seed | 1);
    let load = |text: &[u8]| {
        let (mut b, mut c) = (BodyBuilders::default(), cov(Format::Ldb));
        logical::parse_ldb(text, &mut c, &mut b, &mut imvscan::signatures::RuleTable::default(), &mut |_, _, _| true);
        assert!(c.reconciles(), "ldb accounting must reconcile: {c:?}");
        let rules = b.raw.logical.len() + b.text.logical.len() + b.html.logical.len();
        assert_eq!(rules as u64, c.native_supported);
        (rules, [b.raw.build().unwrap(), b.text.build().unwrap(), b.html.build().unwrap()])
    };
    let (mut loaded, mut matched) = (0u64, 0u64);
    for _ in 0..iters {
        let lines: Vec<Vec<u8>> = (0..1 + r.below(4))
            .map(|_| {
                let base = LOGICAL_SEEDS[r.below(LOGICAL_SEEDS.len())].as_bytes();
                let mut l = if r.below(3) == 0 { mutate(&mut r, base) } else { base.to_vec() };
                for _ in 0..r.below(3) {
                    let at = r.below(l.len() + 1);
                    let end = at + r.below(3).min(l.len() - at);
                    l.splice(at..end, LOGICAL_TOKENS[r.below(LOGICAL_TOKENS.len())].iter().copied());
                }
                l.retain(|&b| b != b'\n');
                l
            })
            .collect();
        let (n, sets) = load(&lines.join(&b'\n'));
        loaded += n as u64;
        let data: Vec<u8> =
            (0..r.below(12)).flat_map(|_| [&b"ab"[..], b"cd", b"EF", b"<b>", b"a\0b\0", b" ", b"."][r.below(7)]).copied().collect();
        let all: usize = sets.iter().map(|s| hits(s, &data)).sum();
        let alone: usize = lines.iter().map(|l| load(l).1.iter().map(|s| hits(s, &data)).sum::<usize>()).sum();
        assert_eq!(all, alone, "{:?} on {data:?}", lines.iter().map(|l| String::from_utf8_lossy(l)).collect::<Vec<_>>());
        assert!(sets.iter().all(|s| hits(s, b"") == 0), "no rule matches nothing");
        matched += all as u64;
    }
    eprintln!("fuzz smoke: seed {seed}, {iters} iterations, {loaded} logical rules loaded, {matched} matched");
    assert!(loaded > 0 && matched > 0, "the fuzzer must reach the evaluation");
}

fn hits(s: &imvscan::signatures::body::BodySet, data: &[u8]) -> usize {
    let mut out = Vec::new();
    s.matches(data, &mut out).unwrap();
    out.len()
}

/// Pieces of PHP code; most orders of them are no PHP at all.
const PHP: &[&str] = &[
    "<?php ",
    "?>",
    "$a",
    "$b",
    "$_POST",
    "['a']",
    "[0]",
    "eval",
    "(",
    ")",
    "{",
    "}",
    "[",
    "]",
    "'",
    "\"",
    "`",
    "\\",
    ".",
    "=",
    ".=",
    ";",
    ",",
    "->",
    "::",
    "base64_decode",
    "'YQ=='",
    "\"\\x61$a\"",
    "<<<A\n",
    "\nA",
    "/*",
    "*/",
    "//",
    "\n",
    "function ",
    "f",
    "fn",
    "=>",
    "class ",
    "if",
    "else ",
    "foreach",
    " as ",
    "?",
    ":",
    "??",
    "new ",
    "use ",
    "match",
    "include ",
    "call_user_func",
    "chr",
    "115",
    "-",
    "^",
    "~",
    "!",
    "(int)",
    "$",
    "\0",
    "#[",
    "return ",
];

#[test]
fn fuzz_php_analysis() {
    use imvscan::intel::php::{LIMITS, Limit, Php, examine};
    let iters: u64 = std::env::var("IMVSCAN_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let seed: u64 = std::env::var("IMVSCAN_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_205);
    let mut r = Rng(seed | 1);
    let mut found = 0u64;
    for _ in 0..iters {
        let mut body = b"<?php ".to_vec();
        for _ in 0..r.below(60) {
            match r.below(12) {
                0 => body.push(r.next() as u8),
                1 => body.extend_from_slice(b"eval($_POST['a']);"),
                _ => body.extend_from_slice(PHP[r.below(PHP.len())].as_bytes()),
            }
        }
        let Php::Found(f) = examine(&body, &|| None) else { continue };
        found += u64::from(!f.observations.is_empty());
        assert!(f.limit != Some(Limit::Work) && f.observations.len() <= LIMITS.per_file, "{:?}", String::from_utf8_lossy(&body));
        let lines = body.iter().filter(|b| **b == b'\n').count() as u64 + 1;
        assert!(f.observations.iter().all(|o| (1..=lines).contains(&o.line)), "{:?}", String::from_utf8_lossy(&body));
    }
    eprintln!("fuzz smoke: seed {seed}, {iters} iterations, {found} files with structures");
    assert!(found > 0, "the fuzzer must reach the structures");
}

/// Content for the normalisers: bytes that change their state, plus arbitrary ones.
const CONTENT: &[&[u8]] = &[
    b"A",
    b"z",
    b" ",
    b"\t",
    b"\r\n",
    b"\x00",
    b"\x7f",
    b"\xce\xb1",
    b"\xff",
    b"<!--",
    b"-->",
    b"<a ",
    b"</B>",
    b"<script>",
    b"</Script>",
    b"<!doctype html>",
    b">",
    b"=\"",
    b"'",
    b"&#102;",
    b"&#x4",
];

fn content(r: &mut Rng) -> Vec<u8> {
    let mut v = Vec::new();
    for _ in 0..r.below(80) {
        match r.below(8) {
            0 => v.push(r.next() as u8),
            _ => v.extend_from_slice(CONTENT[r.below(CONTENT.len())]),
        }
    }
    v
}

/// A view is made of its own alphabet only and is never longer than the content.
fn check_view(raw: &[u8], view: &[u8]) {
    assert!(view.len() <= raw.len(), "longer than the content: {raw:?} -> {view:?}");
    assert!(!view.iter().any(|b| b.is_ascii_uppercase() || b.is_ascii_control()), "{raw:?} -> {view:?}");
    assert!(!view.windows(2).any(|w| w == b"  "), "{raw:?} -> {view:?}");
}

#[test]
fn fuzz_normalised_views() {
    let iters: u64 = std::env::var("IMVSCAN_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let seed: u64 = std::env::var("IMVSCAN_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_205);
    let mut r = Rng(seed | 1);
    let (mut view, mut again) = (Vec::new(), Vec::new());
    for _ in 0..iters {
        let raw = content(&mut r);
        // One budget for everything done with a file, as in a scan.
        let mut work = normalize::Work::new(raw.len(), Default::default());
        normalize::has_view(&raw, &mut work).unwrap();
        normalize::text(&raw, &mut view, &mut work).unwrap();
        check_view(&raw, &view);
        normalize::looks_like_html(&raw, &mut work).unwrap();
        for tags in [normalize::Tags::Keep, normalize::Tags::Remove] {
            normalize::html(&raw, tags, &mut again, &mut work).unwrap();
            check_view(&raw, &again);
        }
        // The buffer of the file before leaves no trace, and a text view is its own view.
        normalize::text(&view, &mut again, &mut normalize::Work::new(view.len(), Default::default())).unwrap();
        assert_eq!(view, again, "{raw:?}");
        // Accepted rules can match: a rule made of the view itself is never refused.
        if view.len() >= 2 {
            let hex: String = view.iter().map(|b| format!("{b:02x}")).collect();
            assert!(!normalize::unmatchable(&parse_content(hex.as_bytes(), Offset::Any).unwrap()), "{view:?}");
        }
    }
    // One large buffer keeps its bound: no growth beyond the largest content.
    let big = b"A \n".repeat(1 << 20);
    let mut buf = Vec::new();
    normalize::text(&big, &mut buf, &mut normalize::Work::new(big.len(), Default::default())).unwrap();
    assert!(buf.capacity() <= big.len(), "{} for {}", buf.capacity(), big.len());
}

/// A value for any place of a manifest: hostile paths, numbers that overflow, other types.
fn json_value(r: &mut Rng) -> serde_json::Value {
    use serde_json::json;
    let max = u64::MAX;
    [
        json!(null),
        json!(0),
        json!(1),
        json!(max),
        json!(-1),
        json!(1.5),
        json!(""),
        json!("sources/local/a.ndb"),
        json!("sources/local/d.cdb"),
        json!("../000001/sources/local/a.ndb"),
        json!("/etc/passwd"),
        json!("sources/local"),
        json!("local"),
        json!("other"),
        json!("ndb"),
        json!("cdb"),
        json!([]),
        json!({}),
        json!({ "a": max, "b": max }),
    ][r.below(19)]
    .clone()
}

/// Changes one place of `v`: another value, one entry less, or an entry twice.
fn mutate_json(r: &mut Rng, v: &mut serde_json::Value) {
    use serde_json::Value;
    let deeper = r.below(8) != 0;
    match v {
        Value::Object(m) if deeper && !m.is_empty() => {
            let key = m.keys().nth(r.below(m.len())).unwrap().clone();
            if r.below(12) == 0 {
                m.remove(&key);
            } else {
                mutate_json(r, m.get_mut(&key).unwrap());
            }
        }
        Value::Array(a) if deeper && !a.is_empty() => {
            let i = r.below(a.len());
            match r.below(6) {
                0 => drop(a.remove(i)),
                1 => a.push(a[i].clone()),
                _ => mutate_json(r, &mut a[i]),
            }
        }
        _ => *v = json_value(r),
    }
}

/// SEC-009: a damaged or hostile manifest is refused, or what is loaded is what it records.
/// Every iteration reads files, so there are fewer of them than for the parsers.
#[test]
fn fuzz_generation_manifest() {
    let iters: u64 = std::env::var("IMVSCAN_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000) / 100;
    let seed: u64 = std::env::var("IMVSCAN_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_205);
    let seeds: [&[u8]; 2] =
        [include_bytes!("../fuzz/seeds/generation_manifest/basic"), include_bytes!("../fuzz/seeds/generation_manifest/databases")];
    let dir = private_dir::PrivateDir::new("fuzz-generation");
    let generation = generation::Generation::new(&dir);
    for s in seeds {
        assert!(generation.accepts(s), "the start corpus must be valid: {}", String::from_utf8_lossy(s));
    }
    let mut r = Rng(seed | 1);
    let mut accepted = 0u64;
    for _ in 0..iters {
        let base = seeds[r.below(seeds.len())];
        let manifest = if r.below(4) == 0 {
            mutate(&mut r, base)
        } else {
            let mut v: serde_json::Value = serde_json::from_slice(base).unwrap();
            for _ in 0..1 + r.below(3) {
                mutate_json(&mut r, &mut v);
            }
            serde_json::to_vec(&v).unwrap()
        };
        accepted += u64::from(generation.accepts(&manifest));
    }
    eprintln!("fuzz smoke: seed {seed}, {iters} iterations, {accepted} manifests accepted");
    assert!(accepted > 0 && accepted < iters, "both outcomes must be reached");
}

/// Found by the test above: the recorded numbers of a source that a scan does not read were used as they
/// are, so a changed manifest could show active rules that no scan has. `accepts` compares them.
#[test]
fn a_manifest_cannot_claim_rules_that_were_not_loaded() {
    let dir = private_dir::PrivateDir::new("fuzz-generation-claims");
    let generation = generation::Generation::new(&dir);
    let base: serde_json::Value = serde_json::from_slice(include_bytes!("../fuzz/seeds/generation_manifest/basic")).unwrap();
    let max = u64::MAX;
    for change in [
        vec![("native_supported", 1)],
        vec![("native_supported", 7), ("physical_lines", 8)],
        vec![("physical_lines", 5)],
        vec![("physical_lines", max), ("suppressed", max - 1)],
        vec![("suppressed", max), ("non_rule_lines", max)],
        vec![("original_bytes", max)],
        vec![("parse_ms", max)],
    ] {
        let mut v = base.clone();
        for (field, n) in &change {
            v["coverage"]["sources"][2][*field] = serde_json::json!(n);
        }
        assert!(generation.accepts(&serde_json::to_vec(&v).unwrap()), "loaded and counted again: {change:?}");
    }
    let mut v = base.clone();
    v["coverage"]["by_provider"] = serde_json::json!({ "a": { "rules_active": max }, "b": { "rules_active": max } });
    generation.accepts(&serde_json::to_vec(&v).unwrap());
}

/// Pieces of a checksum list, good and bad ones.
const LIST: &[&str] = &[
    "# application: wordpress\n",
    "# application: joomla\n",
    "# version: 6.5.2\n",
    "# version: \n",
    "0123456789abcdef0123456789abcdef  wp-includes/version.php\n",
    "0123456789abcdef0123456789abcdef",
    "  ",
    " *",
    "wp-admin",
    "/",
    "..",
    "./",
    "a",
    "\n",
    "\r\n",
    "#",
    ":",
    "\0",
    "\u{e9}",
];

#[test]
fn fuzz_cms_reference_list() {
    use imvscan::intel::cms::reference::parse_list;
    let iters: u64 = std::env::var("IMVSCAN_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let seed: u64 = std::env::var("IMVSCAN_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_205);
    let mut r = Rng(seed | 1);
    let mut accepted = 0u64;
    for _ in 0..iters {
        let mut body = if r.below(2) == 0 { [LIST[0], LIST[2], LIST[4]].concat().into_bytes() } else { Vec::new() };
        for _ in 0..r.below(12) {
            match r.below(12) {
                0 => body.push(r.next() as u8),
                _ => body.extend_from_slice(LIST[r.below(LIST.len())].as_bytes()),
            }
        }
        let Ok((_, files)) = parse_list(&body) else { continue };
        accepted += 1;
        for (path, _) in files.iter() {
            assert!(path.split(|c| *c == b'/').all(|p| !matches!(p, b"" | b"." | b"..")), "{:?}", String::from_utf8_lossy(&body));
        }
    }
    eprintln!("fuzz smoke: seed {seed}, {iters} iterations, {accepted} lists accepted");
    assert!(accepted > 0, "the fuzzer must reach accepted lists");
}

#[test]
fn fuzz_cms_package_list() {
    use imvscan::intel::cms::store::parse_package_list;
    let iters: u64 = std::env::var("IMVSCAN_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let seed: u64 = std::env::var("IMVSCAN_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_223);
    let mut r = Rng(seed | 1);
    let mut accepted = 0u64;
    let (md5, sha) = ("0".repeat(32), "a".repeat(64));
    let sums = format!(r#"{{"md5":"{md5}","sha256":["{sha}","{sha}"]}}"#);
    let parts = ["a.php", "../x", "/", "b/c", "..", "\\/", "\"", "{", "}", "[", ",", ":", "\\n", "null", &md5, &sums];
    for _ in 0..iters {
        let mut files = Vec::new();
        for i in 0..r.below(4) {
            let name = if r.below(3) == 0 { format!("{i}{}", parts[r.below(parts.len())]) } else { format!("d/{i}.php") };
            files.push(format!(r#""{name}":{sums}"#));
        }
        let mut body = format!(r#"{{"plugin":"a","version":"1","files":{{{}}}}}"#, files.join(",")).into_bytes();
        for _ in 0..r.below(3) {
            let at = r.below(body.len());
            match r.below(3) {
                0 => body[at] = r.next() as u8,
                1 => body.truncate(at.max(1)),
                _ => drop(body.splice(at..at, parts[r.below(parts.len())].bytes())),
            }
        }
        let Ok((files, _)) = parse_package_list(&body, "a", "1") else { continue };
        accepted += 1;
        for (path, _) in files.iter() {
            assert!(path.split(|c| *c == b'/').all(|p| !matches!(p, b"" | b"." | b"..")), "{:?}", String::from_utf8_lossy(&body));
        }
    }
    eprintln!("fuzz smoke: seed {seed}, {iters} iterations, {accepted} package lists accepted");
    assert!(accepted > 0, "the fuzzer must reach accepted lists");
}
