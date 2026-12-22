// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Fuzz target: .ign/.ign2 exclusion lists with provider and global scope through the product loader
// Implements: ADR-041, SEC-009
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — fuzz target
// =============================================================================
//! Fuzz target: ClamAV exclusion lists (`.ign` / `.ign2`, ADR-041) through the product loader,
//! together with a small hash database so that suppression decisions are exercised.
//! Properties: no panic; a malformed list fails the whole load (never a partial list);
//! on success every source reconciles and suppressed + active = valid rules.
#![no_main]

use std::collections::BTreeSet;

use imvscan::signatures::{Format, Source, load_sources};
use imvscan_fuzz::fresh;
use libfuzzer_sys::fuzz_target;

// Three valid rules (size 0 is invalid for .hdb, so every size here is > 0).
const HDB: &[u8] = b"d41d8cd98f00b204e9800998ecf8427e:3:Fuzz.Empty\n\
44d88612fea8a8f36de82e1278abb02f:68:Fuzz.Eicar.Like\n\
0cc175b9c0f1b6a831c399e269772661:1:Win.Test.A-1\n";

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else { return };
    let dir = fresh("excl");
    let ign = dir.join(if sel & 1 == 0 { "fuzz.ign" } else { "fuzz.ign2" });
    std::fs::write(&ign, body).expect("write ign");
    let hdb = dir.join("fuzz.hdb");
    std::fs::write(&hdb, HDB).expect("write hdb");
    let fmt = if sel & 1 == 0 { Format::Exclusion("ign") } else { Format::Exclusion("ign2") };
    // Same provider, or another provider with global scope (bit 1).
    let (p_ign, global) = if sel & 2 == 0 { ("fuzz", BTreeSet::new()) } else { ("other", BTreeSet::from(["other".to_string()])) };
    let srcs =
        [Source { provider: "fuzz".into(), path: hdb, format: Format::Hdb }, Source { provider: p_ign.into(), path: ign, format: fmt }];
    match load_sources(&srcs, Vec::new(), &global) {
        Ok(rs) => {
            assert!(rs.coverage.reconciled, "coverage report must reconcile");
            let mut sup = 0;
            let mut active = 0;
            for c in &rs.coverage.sources {
                assert!(c.reconciles(), "accounting must reconcile: {c:?}");
                sup += c.suppressed;
                active += c.native_supported;
            }
            assert_eq!(sup + active, 3, "every valid hash rule is active or suppressed");
            assert_eq!(rs.hashes.len() as u64, active);
        }
        Err(e) => assert!(e.0.contains("load refused"), "unexpected load error: {}", e.0),
    }
});
