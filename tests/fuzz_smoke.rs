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
use imvscan::signatures::{Format, SourceCoverage, ndb, normalize};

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
