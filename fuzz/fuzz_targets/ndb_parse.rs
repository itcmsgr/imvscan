// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: .ndb parser plus prefix-index versus reference-automaton equivalence on the parsed rules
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
//! Fuzz target: ClamAV `.ndb` extended-signature parser (hostile signature input).
//! Properties: no panic; accounting reconciles; every accepted signature set gives the
//! same anchor hits and matches with the prefix-window index and the reference automaton,
//! on the input itself (worst case: data that contains the signature text).
#![no_main]

use std::path::Path;

use imvscan::signatures::{Format, SourceCoverage, ndb};
use imvscan_fuzz::{assert_equivalent, build_both};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Rules first, a 0x00 separator, then scan data (default: the rule text itself).
    let (rules, buf) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, data),
    };
    let mut cov = SourceCoverage::new("fuzz", Path::new("fuzz.ndb"), Format::Ndb);
    let (prefix, reference) = build_both(|b| {
        let mut cov = SourceCoverage::new("fuzz", Path::new("fuzz.ndb"), Format::Ndb);
        let mut meta = imvscan::signatures::RuleTable::default();
        let mut keep = |_: usize, _: &[u8], _: &str| true;
        let mut all = imvscan::signatures::body::BodyBuilders::default();
        ndb::parse_ndb(rules, &mut cov, &mut all, &mut meta, &mut keep);
        *b = all.raw;
    });
    let mut meta = imvscan::signatures::RuleTable::default();
    let mut keep = |_: usize, _: &[u8], _: &str| true;
    ndb::parse_ndb(rules, &mut cov, &mut imvscan::signatures::body::BodyBuilders::default(), &mut meta, &mut keep);
    assert!(cov.reconciles(), "ndb accounting must reconcile: {cov:?}");
    assert_eq!(prefix.sig_count(), reference.sig_count());
    assert_equivalent(&prefix, &reference, buf);
});
