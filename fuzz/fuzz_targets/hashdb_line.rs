// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: .hdb/.hsb hash-signature parser with accounting reconciliation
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
//! Fuzz target: ClamAV `.hdb` / `.hsb` hash-signature parser (hostile signature input).
//! Properties: no panic; per-source accounting reconciles; lookups on the built index never panic.
#![no_main]

use std::path::Path;

use imvscan::filesystem::reader::Digests;
use imvscan::signatures::hashdb::{self, Family, HashBuilder};
use imvscan::signatures::{Format, SourceCoverage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else { return };
    let (fmt, fam) = match sel % 3 {
        0 => (Format::Hsb, Family::ClamAv),
        1 => (Format::LmdMd5, Family::Md5),
        _ => (Format::LmdSha256, Family::Sha256),
    };
    let mut cov = SourceCoverage::new("fuzz", Path::new("fuzz.hdb"), fmt);
    let mut b = HashBuilder::default();
    let mut meta = imvscan::signatures::RuleTable::default();
    // Exercise the exclusion callback too: drop every rule whose name starts with 'X'.
    let mut keep = |_: usize, _: &[u8], name: &str| !name.starts_with('X');
    hashdb::parse(body, fam, &mut cov, &mut b, &mut meta, &mut keep);
    assert!(cov.reconciles(), "hash accounting must reconcile: {cov:?}");
    let (idx, dups) = b.build();
    assert!(dups.iter().all(|&i| (i as usize) < meta.len()), "a duplicate names an unknown rule index");
    let size = body.len() as u64;
    let w = idx.want(size);
    let d = Digests { md5: w.md5.then_some([0u8; 16]), sha1: w.sha1.then_some([0u8; 20]), sha256: w.sha256.then_some([0u8; 32]) };
    let mut out = Vec::new();
    idx.lookup(size, &d, &mut out);
    assert!(out.iter().all(|&i| (i as usize) < meta.len()), "lookup returned an unknown rule index");
});
