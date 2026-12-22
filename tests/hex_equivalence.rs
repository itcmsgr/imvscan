// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: HEX matcher equivalence: strongest-part anchoring with verify-on-hit versus the reference collect-and-sort matcher on randomized signature sets
// Implements: R38
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — randomized equivalence test design and implementation
// =============================================================================
//! Differential test: the default matcher (one prefix-window anchor per
//! signature on its strongest part, verify-on-hit, ordered second pass for
//! multi-part signatures) vs. the P1 reference oracle (`build_reference`:
//! Aho-Corasick over every part anchor, collect, sort, verify). Both must
//! produce the identical matching rule list for every input. The default
//! matcher spends no more verification work than the reference and stores no
//! hits, so it may complete where the reference exceeds its hit budget, never
//! the other way round.
//!
//! Signature generator stresses: 2- and 3-byte anchors, anchors that are
//! prefixes of other anchors, many anchors sharing one 4-byte window, nibble
//! masks, `??`, bounded `{n-m}`/`[x-y]` gaps, unbounded `*`, `Abs`/`EOF`
//! offsets, duplicate signatures. Buffers: random bytes, a 3-letter alphabet
//! (dense overlapping hits), and concatenations of signature instantiations.
//! Iterations: `IMVSCAN_EQ_ITERS` (default 3000), seed `IMVSCAN_EQ_SEED`.
//! Further cases: a positive sample synthesized from every generated
//! signature (wildcards and gaps filled deterministically) and adversarial
//! inputs made of repeated weak anchors around rare strong ones.

use imvscan::signatures::body::{BodyBuilder, BodySet, BodySig, Elem, Offset, parse_content, parse_offset};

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

/// Alphabet-restricted static bytes so that anchors collide and share windows.
fn byte(r: &mut Rng, alpha: &[u8]) -> u8 {
    alpha[r.below(alpha.len())]
}

/// `min + below(extra)` random alphabet bytes as hex.
fn static_run(r: &mut Rng, alpha: &[u8], min: usize, extra: usize) -> String {
    let n = min + r.below(extra);
    (0..n).map(|_| format!("{:02x}", byte(r, alpha))).collect()
}

/// Returns (content, offset).
fn gen_sig(r: &mut Rng, alpha: &[u8], prefixes: &[String]) -> (String, String) {
    let mut parts = Vec::new();
    for _ in 0..1 + r.below(3) {
        let mut p = String::new();
        // Optionally reuse a shared prefix (same 4-byte window, prefix-of-other anchors).
        if !prefixes.is_empty() && r.below(3) == 0 {
            p.push_str(&prefixes[r.below(prefixes.len())]);
        }
        p.push_str(&static_run(r, alpha, 2, 5));
        for _ in 0..r.below(3) {
            match r.below(5) {
                0 => p.push_str("??"),
                1 => p.push_str(&format!("{:x}?", byte(r, alpha) >> 4)),
                2 => p.push_str(&format!("?{:x}", byte(r, alpha) & 15)),
                3 => {
                    let lo = r.below(4);
                    p.push_str(&format!("{{{}-{}}}", lo, lo + r.below(5)));
                }
                _ => p.push_str(&format!("{{{}}}", 1 + r.below(3))),
            }
            p.push_str(&static_run(r, alpha, 2, 4));
        }
        parts.push(p);
    }
    let content = parts.join("*");
    let off = match r.below(6) {
        0 => format!("{}", r.below(16)),
        1 => format!("{},{}", r.below(16), r.below(32)),
        2 => format!("EOF-{}", r.below(64)),
        3 => format!("EOF-{},{}", r.below(64), r.below(32)),
        _ => "*".to_string(),
    };
    (content, off)
}

fn instantiate(r: &mut Rng, content: &str, alpha: &[u8]) -> Vec<u8> {
    // Crude instantiation: static hex pairs as bytes, wildcards as random alphabet bytes.
    let b = content.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'*' => {
                for _ in 0..r.below(8) {
                    out.push(byte(r, alpha));
                }
                i += 1;
            }
            b'{' => {
                let j = i + b[i..].iter().position(|&c| c == b'}').unwrap();
                for _ in 0..r.below(6) {
                    out.push(byte(r, alpha));
                }
                i = j + 1;
            }
            _ if i + 1 < b.len() => {
                let s = std::str::from_utf8(&b[i..i + 2]).unwrap();
                out.push(u8::from_str_radix(s, 16).unwrap_or_else(|_| byte(r, alpha)));
                i += 2;
            }
            _ => i += 1,
        }
    }
    out
}

fn build(sigs: &[BodySig], reference: bool) -> BodySet {
    let mut b = BodyBuilder::default();
    for (i, s) in sigs.iter().enumerate() {
        b.add(s.clone(), i as u32);
    }
    if reference { b.build_reference() } else { b.build() }.unwrap()
}

/// Compare default and reference on `buf`. Returns (default rules, reference budget exceeded).
fn compare(new: &BodySet, old: &BodySet, buf: &[u8], ctx: &str) -> (Vec<u32>, bool) {
    let (mut on, mut oo) = (Vec::new(), Vec::new());
    let rn = new.matches(buf, &mut on).is_ok();
    let ro = old.matches(buf, &mut oo).is_ok();
    if ro {
        assert_eq!((rn, &on), (ro, &oo), "match results differ ({ctx})");
    } else {
        // Reference exhausted a budget: its partial list must be contained in the default's.
        assert!(oo.iter().all(|r| on.contains(r)), "default lost a reference match ({ctx})");
    }
    assert!(rn || !ro, "default exceeded the work budget where the reference completed ({ctx})");
    (on, !ro)
}

#[test]
fn default_matcher_equals_reference() {
    let iters: u64 = std::env::var("IMVSCAN_EQ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(3000);
    let seed: u64 = std::env::var("IMVSCAN_EQ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(20_261_205);
    let mut r = Rng(seed | 1);
    let (mut total_hits, mut total_matches, mut budget_cases) = (0usize, 0usize, 0usize);
    for it in 0..iters {
        let alpha: Vec<u8> = match it % 3 {
            0 => b"ABC".to_vec(),
            1 => (0..=255).collect(),
            _ => vec![0x00, 0xff, 0x41, 0x42, 0x0f, 0xf0],
        };
        let np = r.below(4);
        let prefixes: Vec<String> = (0..np).map(|_| static_run(&mut r, &alpha, 1, 4)).collect();
        let mut sigs = Vec::new();
        let mut contents = Vec::new();
        for _ in 0..1 + r.below(40) {
            let (c, o) = gen_sig(&mut r, &alpha, &prefixes);
            if let Ok(off) = parse_offset(&o)
                && let Ok(s) = parse_content(c.as_bytes(), off)
            {
                if r.below(10) == 0 {
                    sigs.push(s.clone()); // duplicate alias
                }
                sigs.push(s);
                contents.push(c);
            }
        }
        if sigs.is_empty() {
            continue;
        }
        let new = build(&sigs, false);
        let old = build(&sigs, true);
        assert_eq!(new.anchor_count(), old.anchor_count());
        for k in 0..4 {
            let len = r.below(2048);
            let buf: Vec<u8> = match k {
                0 => (0..len).map(|_| r.next() as u8).collect(),
                1 => (0..len).map(|_| byte(&mut r, &alpha)).collect(),
                _ => {
                    let mut v = Vec::new();
                    for _ in 0..1 + r.below(6) {
                        let c = &contents[r.below(contents.len())];
                        v.extend((0..r.below(32)).map(|_| byte(&mut r, &alpha)));
                        v.extend(instantiate(&mut r, c, &alpha));
                    }
                    v
                }
            };
            total_hits += old.anchor_hits(&buf).map_or(0, |h| h.len());
            let (on, exceeded) = compare(&new, &old, &buf, &format!("seed {seed}, iteration {it}, buffer {k}"));
            budget_cases += usize::from(exceeded);
            total_matches += on.len();
        }
    }
    eprintln!(
        "equivalence: seed {seed}, {iters} sets, {total_hits} anchor hits, {total_matches} rule matches, {budget_cases} budget cases"
    );
    assert!(total_hits > 0 && total_matches > 0, "the generator must produce hits and matches");
}

#[test]
fn negative_and_boundary_fixtures() {
    // Anchors at buffer edges, anchors longer than the buffer, prefix-of-other anchors,
    // 2/3/4-byte windows, and a buffer shorter than every window.
    let cases: &[(&str, &[u8], bool)] = &[
        ("4142", b"AB", true),
        ("4142", b"A", false),
        ("414243", b"xABC", true),
        ("414243", b"ABx", false),
        ("41424344", b"ABCD", true),
        ("41424344", b"ABC", false),
        ("4142434445", b"ABCDx", false),
        ("4142434445", b"xxABCDE", true),
        ("41424344*41424344", b"ABCDABCD", true),
        ("41424344*41424344", b"ABCDABC", false),
        ("4142{1-2}4344", b"ABxCD", true),
        ("4142{1-2}4344", b"ABCD", false),
        ("4?4243", b"\x4fBC", true),
        ("4?4243", b"\x5fBC", false),
        ("4?42", b"\x4fB", false), // one static byte: rejected by the grammar (no_static_2)
        ("", b"", false),
    ];
    for &(c, data, want) in cases {
        let Ok(s) = parse_content(c.as_bytes(), parse_offset("*").unwrap()) else {
            assert!(!want);
            continue;
        };
        for reference in [false, true] {
            let set = build(std::slice::from_ref(&s), reference);
            let mut out = Vec::new();
            set.matches(data, &mut out).unwrap();
            assert_eq!(!out.is_empty(), want, "{c} on {data:?} (reference={reference})");
        }
    }
    // Several anchors sharing one 4-byte window and one being a prefix of another.
    let sigs: Vec<BodySig> = ["41424344", "4142434445", "414243444546", "4142"]
        .iter()
        .map(|c| parse_content(c.as_bytes(), parse_offset("*").unwrap()).unwrap())
        .collect();
    let (n, o) = (build(&sigs, false), build(&sigs, true));
    for data in [&b"ABCDEF"[..], b"ABCD", b"xABCDExABxABCDEF", b"ABABAB"] {
        assert_eq!(n.anchor_hits(data).unwrap(), o.anchor_hits(data).unwrap(), "{data:?}");
    }
}

/// Hit budget (> HIT_BUDGET = 20M hits): the reference exceeds it, the default matcher
/// stores no hits and completes. Release only:
/// `cargo test --release --test hex_equivalence -- --ignored`.
#[test]
#[ignore]
fn hit_budget_does_not_limit_the_default_matcher() {
    let one = vec![parse_content(b"4142", parse_offset("*").unwrap()).unwrap()];
    let data = b"AB".repeat(10_000_001);
    let (n, o) = (build(&one, false), build(&one, true));
    assert!(n.anchor_hits(&data).is_ok() && o.anchor_hits(&data).is_ok(), "10M hits are within the budget");
    // Two anchors → ~20M hits + 1 > budget for the reference.
    let two = vec![one[0].clone(), parse_content(b"4241", parse_offset("*").unwrap()).unwrap()];
    let (n, o) = (build(&two, false), build(&two, true));
    assert!(o.anchor_hits(&data).is_err());
    let (mut a, mut b) = (Vec::new(), Vec::new());
    assert!(o.matches(&data, &mut b).is_err());
    assert!(n.matches(&data, &mut a).is_ok());
    assert_eq!(a, vec![0, 1]);
    // A weak part repeated 20M times around one strong part: complete, matched.
    let multi = vec![parse_content(b"4142*434445464748494a", parse_offset("*").unwrap()).unwrap()];
    let mut data = b"AB".repeat(10_000_000);
    data.extend_from_slice(b"CDEFGHIJ");
    let mut a = Vec::new();
    assert!(build(&multi, false).matches(&data, &mut a).is_ok());
    assert_eq!(a, vec![0]);
}

/// A byte string that matches `s` by construction: wildcards, nibbles, gaps and
/// separators filled with `fill`, placed at its offset. `None` if no buffer can satisfy
/// the offset (EOF offset shorter than the signature).
fn sample(s: &BodySig, fill: u8) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    for (i, p) in s.parts.iter().enumerate() {
        if i > 0 {
            v.resize(v.len() + s.sep_min[i - 1], fill);
        }
        for e in p.elems.iter() {
            match e {
                Elem::Seg { bytes, mask } => {
                    for (j, &b) in bytes.iter().enumerate() {
                        let m = mask.as_ref().map_or(0xFF, |m| m[j]);
                        v.push((b & m) | (fill & !m));
                    }
                }
                Elem::Gap { min, .. } => v.resize(v.len() + min, fill),
            }
        }
    }
    match s.offset {
        Offset::Any => Some(v),
        Offset::Abs { start, .. } => {
            let mut out = vec![fill; start];
            out.extend(v);
            Some(out)
        }
        Offset::Eof { back, .. } => {
            let pad = back.checked_sub(v.len())?;
            v.resize(v.len() + pad, fill);
            Some(v)
        }
    }
}

/// (a) Every signature matches its own synthesized sample under both matchers, and the
/// whole rule list for that sample is identical.
#[test]
fn positive_sample_of_every_signature() {
    let mut r = Rng(0x5eed_a11c_0de5_eed5);
    let (mut samples, mut unsatisfiable) = (0usize, 0usize);
    for it in 0..400 {
        let alpha: Vec<u8> = match it % 3 {
            0 => b"ABC".to_vec(),
            1 => (0..=255).collect(),
            _ => vec![0x00, 0xff, 0x41, 0x42, 0x0f, 0xf0],
        };
        let prefixes: Vec<String> = (0..r.below(4)).map(|_| static_run(&mut r, &alpha, 1, 4)).collect();
        let mut sigs = Vec::new();
        for _ in 0..1 + r.below(30) {
            let (c, o) = gen_sig(&mut r, &alpha, &prefixes);
            if let Ok(off) = parse_offset(&o)
                && let Ok(s) = parse_content(c.as_bytes(), off)
            {
                sigs.push(s);
            }
        }
        if sigs.is_empty() {
            continue;
        }
        let (new, old) = (build(&sigs, false), build(&sigs, true));
        for (i, s) in sigs.iter().enumerate() {
            let fill = alpha[i % alpha.len()];
            let Some(buf) = sample(s, fill) else {
                unsatisfiable += 1;
                continue;
            };
            let (on, _) = compare(&new, &old, &buf, &format!("iteration {it}, signature {i}"));
            assert!(on.contains(&(i as u32)), "signature {i} does not match its own sample (iteration {it})");
            samples += 1;
        }
    }
    eprintln!("positive samples: {samples} matched, {unsatisfiable} with an unsatisfiable EOF offset");
    assert!(samples > 1000);
}

/// (b) High hit density: weak (2- and 3-byte) parts repeated thousands of times, strong
/// parts placed rarely, out of order, or not at all.
#[test]
fn adversarial_repeated_weak_anchors() {
    let mut r = Rng(0xadd5_eed0_0bad_cafe);
    let spec: &[(&str, &str)] = &[
        ("4142*434445464748", "*"),
        ("4142*434445464748*4142", "*"),
        ("434445464748*4142", "*"),
        ("4142{1-4}43*4445464748*414243", "*"),
        ("4142*4142*4142*4344454647", "*"),
        ("41424?*434445464748", "EOF-40,30"),
        ("4142??43*44454647", "3,100"),
        ("4142", "17"),
        ("41424344", "*"),
        ("4241*4344454647", "*"),
        ("00ff*434445464748", "*"),
    ];
    let sigs: Vec<BodySig> = spec.iter().map(|(c, o)| parse_content(c.as_bytes(), parse_offset(o).unwrap()).unwrap()).collect();
    let (new, old) = (build(&sigs, false), build(&sigs, true));
    let mut matched = 0;
    for case in 0..300 {
        let weak: &[&[u8]] = &[b"AB", b"ABC", b"BA", b"\x00\xff", b"AB?C"];
        let mut buf = Vec::new();
        for _ in 0..r.below(4000) {
            buf.extend_from_slice(weak[r.below(weak.len())]);
            if r.below(500) == 0 {
                buf.extend_from_slice([&b"CDEFGH"[..], b"DEFG", b"CDEFG", b"ABCD"][r.below(4)]);
            }
        }
        let (on, _) = compare(&new, &old, &buf, &format!("adversarial case {case}"));
        matched += on.len();
    }
    eprintln!("adversarial: 300 buffers, {matched} rule matches");
    assert!(matched > 0);
}
