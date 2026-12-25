// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: bounded YARA rule loading through the product loader and one engine scan
// Implements: SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: YARA rule loading through the product loader (YARA-X, includes disabled).
//! Bounded: inputs above 4 KiB are ignored, so a single execution stays short.
//! Properties: no panic (compiler panics are contained and reported as errors by the
//! product); on success the per-source accounting reconciles; scanning one fixed sample
//! with the compiled rules through the engine gives exactly one result.
#![no_main]

use std::collections::BTreeSet;

use imvscan::engine::{ScanOptions, scan};
use imvscan::signatures::{Format, Source, load_sources};
use imvscan_fuzz::fresh;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 4096 {
        return;
    }
    let dir = fresh("yara");
    let path = dir.join("fuzz.yar");
    std::fs::write(&path, data).unwrap();
    let src = Source { provider: "fuzz".into(), path, format: Format::Yara };
    if let Ok(rs) = load_sources(&[src], Vec::new(), &BTreeSet::new()) {
        for c in &rs.coverage.sources {
            assert!(c.reconciles(), "YARA accounting must reconcile: {c:?}");
        }
        if rs.yara.is_some() {
            // One fixed sample through the product engine (1 worker, 1 s YARA timeout).
            let tree = dir.join("tree");
            std::fs::create_dir_all(&tree).unwrap();
            std::fs::write(tree.join("sample.php"), b"MZ\x90\x00 fuzz <?php eval($x); ?>").unwrap();
            let mut cfg = imvscan::config::Config::default();
            (cfg.scan.workers, cfg.scan.yara_timeout_s) = (1, 1);
            let opts = ScanOptions::governed(&imvscan::governor::JobBudget::manual(&cfg, imvscan::platform::CancelToken::new()));
            let res = scan(&[tree], &rs, &opts);
            assert_eq!(res.len(), 1, "exactly one result for one file");
        }
    }
});
