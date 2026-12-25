// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: .ldb parser and evaluation of logical rules, alone and together
// Implements: SEC-003, SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: ClamAV `.ldb` logical-signature parser (hostile signature input).
//! Properties: no panic; accounting reconciles; a rejected record loads nothing; no rule
//! matches empty content; a rule gives the same result alone as together with the others.
#![no_main]

use std::path::Path;

use imvscan::signatures::body::{BodyBuilders, BodySet};
use imvscan::signatures::{Format, RuleTable, SourceCoverage, logical};
use libfuzzer_sys::fuzz_target;

fn load(rules: &[u8]) -> [BodySet; 3] {
    let mut cov = SourceCoverage::new("fuzz", Path::new("fuzz.ldb"), Format::Ldb);
    let (mut b, mut meta) = (BodyBuilders::default(), RuleTable::default());
    logical::parse_ldb(rules, &mut cov, &mut b, &mut meta, &mut |_, _, _| true);
    assert!(cov.reconciles(), "ldb accounting must reconcile: {cov:?}");
    assert_eq!(meta.len() as u64, cov.native_supported);
    let sets = [b.raw, b.text, b.html].map(|b| b.build().expect("matcher"));
    assert!(cov.native_supported > 0 || sets.iter().all(|s| s.sig_count() == 0));
    sets
}

/// Number of matches, or `None` if a budget was exhausted.
fn hits(sets: &[BodySet; 3], data: &[u8]) -> Option<usize> {
    let mut out = Vec::new();
    sets.iter().all(|s| s.matches(data, &mut out).is_ok()).then_some(out.len())
}

fuzz_target!(|data: &[u8]| {
    // Rules first, a 0x01 separator, then scan data (default: the rule text itself).
    let (rules, buf) = match data.iter().position(|&b| b == 1) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, data),
    };
    let sets = load(rules);
    assert_eq!(hits(&sets, b""), Some(0));
    let alone: Option<usize> = rules.split(|&b| b == b'\n').map(|l| hits(&load(l), buf)).sum();
    if let (Some(all), Some(alone)) = (hits(&sets, buf), alone) {
        assert_eq!(all, alone);
    }
});
