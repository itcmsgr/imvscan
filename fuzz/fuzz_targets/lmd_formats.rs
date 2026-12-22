// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: LMD md5v2/sha256v2/hex.dat files through the product loader
// Implements: SEC-003, SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: Linux Malware Detect formats (md5v2.dat, sha256v2.dat, hex.dat), parsed by
//! file through the product loader (`load_sources`), so detection by file name, size limits
//! and the coverage report are exercised as in a real rules directory.
//! Properties: no panic; every per-source coverage record reconciles; totals are consistent.
#![no_main]

use std::collections::BTreeSet;

use imvscan::signatures::{Format, Source, load_sources};
use imvscan_fuzz::fresh;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else { return };
    let (name, format) = match sel % 3 {
        0 => ("md5v2.dat", Format::LmdMd5),
        1 => ("sha256v2.dat", Format::LmdSha256),
        _ => ("hex.dat", Format::LmdHex),
    };
    let dir = fresh("lmd");
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write input");
    let src = Source { provider: "fuzz".into(), path, format };
    match load_sources(&[src], Vec::new(), &BTreeSet::new()) {
        Ok(rs) => {
            assert!(rs.coverage.reconciled, "coverage report must reconcile");
            for c in &rs.coverage.sources {
                assert!(c.reconciles(), "LMD accounting must reconcile: {c:?}");
            }
            let mut out = Vec::new();
            let _ = rs.patterns.matches(body, &mut out);
            assert!(out.iter().all(|&i| (i as usize) < rs.meta.len()));
        }
        Err(e) => assert!(!e.0.is_empty()),
    }
});
