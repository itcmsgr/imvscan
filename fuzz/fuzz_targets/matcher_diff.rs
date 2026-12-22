// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: differential matcher test, default matcher versus the preserved collect-and-sort reference
// Implements: R38, SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — differential fuzz target
// =============================================================================
//! Fuzz target: differential matcher test. Random structured hex signatures and random data
//! drive both the default matcher (`build`: strongest-part anchor, verify-on-hit, ordered
//! second pass) and the preserved P1 reference (`build_reference`: Aho-Corasick over every
//! part anchor, collect, sort, verify). Matching rules must be identical whenever the
//! reference completes; the default never exceeds a budget where the reference completes
//! (an exceeded budget is an `Err`, i.e. PARTIAL); a reused scratch changes nothing.
//!
//! Generator (driven by the fuzz input): small alphabets so that anchors collide, shared
//! prefixes (anchors that are prefixes of others / share a 4-byte window), `??`, nibble masks,
//! bounded `{n-m}` and `{n}` gaps, `*` part splits, Abs/EOF offsets, duplicate signatures.
//! Data: the remaining input bytes mapped onto the alphabet, plus instantiated signatures.
#![no_main]

use imvscan::signatures::body::{parse_content, parse_offset};
use imvscan_fuzz::{Bytes, assert_equivalent, build_both};
use libfuzzer_sys::fuzz_target;

const ALPHAS: &[&[u8]] = &[b"ab", b"abc", b"\x00\x01\xff", b"ABCDEFGH", b"<?php eval(base64_"];

fn static_run(u: &mut Bytes, alpha: &[u8], min: usize, extra: usize, raw: &mut Vec<u8>) -> String {
    let n = min + u.below(extra);
    (0..n)
        .map(|_| {
            let b = alpha[u.below(alpha.len())];
            raw.push(b);
            format!("{b:02x}")
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let mut u = Bytes(data);
    let alpha = ALPHAS[u.below(ALPHAS.len())];
    let mut sigs = Vec::new();
    let mut raws: Vec<Vec<u8>> = Vec::new();
    let mut prefixes: Vec<String> = Vec::new();
    for _ in 0..1 + u.below(24) {
        let mut parts = Vec::new();
        let mut raw = Vec::new();
        for _ in 0..1 + u.below(3) {
            let mut p = String::new();
            if !prefixes.is_empty() && u.below(3) == 0 {
                let pre = prefixes[u.below(prefixes.len())].clone();
                for i in (0..pre.len()).step_by(2) {
                    raw.push(u8::from_str_radix(&pre[i..i + 2], 16).unwrap());
                }
                p.push_str(&pre);
            }
            let s = static_run(&mut u, alpha, 2, 5, &mut raw);
            if u.below(4) == 0 {
                prefixes.push(s.clone());
            }
            p.push_str(&s);
            for _ in 0..u.below(3) {
                let b = alpha[u.below(alpha.len())];
                match u.below(5) {
                    0 => p.push_str("??"),
                    1 => p.push_str(&format!("{:x}?", b >> 4)),
                    2 => p.push_str(&format!("?{:x}", b & 15)),
                    3 => {
                        let lo = u.below(4);
                        p.push_str(&format!("{{{}-{}}}", lo, lo + u.below(5)));
                    }
                    _ => p.push_str(&format!("{{{}}}", 1 + u.below(3))),
                }
                raw.push(b);
                p.push_str(&static_run(&mut u, alpha, 2, 4, &mut raw));
            }
            parts.push(p);
        }
        let content = parts.join("*");
        let off = match u.below(6) {
            0 => format!("{}", u.below(16)),
            1 => format!("{},{}", u.below(16), u.below(32)),
            2 => format!("EOF-{}", u.below(64)),
            3 => format!("EOF-{},{}", u.below(64), u.below(32)),
            _ => "*".to_string(),
        };
        let Ok(off) = parse_offset(&off) else { continue };
        if let Ok(sig) = parse_content(content.as_bytes(), off) {
            // Occasionally duplicate (alias path).
            if u.below(8) == 0 {
                sigs.push(sig.clone());
            }
            sigs.push(sig);
            raws.push(raw);
        }
    }
    if sigs.is_empty() {
        return;
    }
    // Data: remaining input mapped onto the alphabet, with signature instantiations spliced in.
    let mut buf: Vec<u8> = u.0.iter().map(|&b| alpha[b as usize % alpha.len()]).take(8192).collect();
    for r in &raws {
        let at = if buf.is_empty() { 0 } else { (r.len() * 7919) % (buf.len() + 1) };
        buf.splice(at..at, r.iter().copied());
    }
    let (prefix, reference) = build_both(|b| {
        for (i, s) in sigs.iter().enumerate() {
            b.add(s.clone(), i as u32);
        }
    });
    assert_eq!(prefix.anchor_count(), reference.anchor_count());
    assert_equivalent(&prefix, &reference, &buf);
    assert_equivalent(&prefix, &reference, &[]);
});
